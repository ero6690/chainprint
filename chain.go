package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

const defaultTLSPort = "443"

// Link is one certificate in a peer-presented chain.
type Link struct {
	Index     int
	Subject   string
	Issuer    string
	NotBefore time.Time
	NotAfter  time.Time
	DNSNames  []string
	IsCA      bool
	Serial    string
}

// Chain captures the certificates returned by a TLS endpoint.
type Chain struct {
	Host        string
	Address     string
	FetchedAt   time.Time
	Verified    bool
	VerifyError string
	Links       []Link
}

// normalizeAddress accepts host, host:port, or [ipv6]:port.
func normalizeAddress(raw string) (string, string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", errors.New("empty target")
	}
	if strings.Contains(raw, "://") {
		return "", "", fmt.Errorf("target %q must be host[:port], not a URL", raw)
	}
	if host, port, err := net.SplitHostPort(raw); err == nil {
		if host == "" || port == "" {
			return "", "", fmt.Errorf("invalid target %q", raw)
		}
		return host, net.JoinHostPort(host, port), nil
	}
	return raw, net.JoinHostPort(raw, defaultTLSPort), nil
}

// FetchChain opens a TLS connection and records the peer certificate chain.
func FetchChain(ctx context.Context, target string, timeout time.Duration) (*Chain, error) {
	host, address, err := normalizeAddress(target)
	if err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	dialer := &net.Dialer{Timeout: timeout}
	rawConn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", address, err)
	}
	defer rawConn.Close()

	config := &tls.Config{
		ServerName:         host,
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true,
	}
	conn := tls.Client(rawConn, config)
	handshakeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := conn.HandshakeContext(handshakeCtx); err != nil {
		return nil, fmt.Errorf("tls handshake %s: %w", address, err)
	}
	defer conn.Close()

	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return nil, fmt.Errorf("no peer certificates from %s", address)
	}
	chain := &Chain{
		Host:      host,
		Address:   address,
		FetchedAt: time.Now().UTC(),
	}
	for i, cert := range state.PeerCertificates {
		chain.Links = append(chain.Links, Link{
			Index:     i + 1,
			Subject:   cert.Subject.String(),
			Issuer:    cert.Issuer.String(),
			NotBefore: cert.NotBefore.UTC(),
			NotAfter:  cert.NotAfter.UTC(),
			DNSNames:  append([]string(nil), cert.DNSNames...),
			IsCA:      cert.IsCA,
			Serial:    cert.SerialNumber.String(),
		})
	}
	chain.Verified, chain.VerifyError = verifyPeer(host, state.PeerCertificates)
	return chain, nil
}

func verifyPeer(host string, certs []*x509.Certificate) (bool, string) {
	if len(certs) == 0 {
		return false, "no certificates"
	}
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	intermediates := x509.NewCertPool()
	for _, cert := range certs[1:] {
		intermediates.AddCert(cert)
	}
	options := x509.VerifyOptions{
		DNSName:       host,
		Roots:         roots,
		Intermediates: intermediates,
	}
	if _, err := certs[0].Verify(options); err != nil {
		return false, err.Error()
	}
	return true, ""
}

// PrintChain writes one line per certificate plus verification context.
func PrintChain(w io.Writer, chain *Chain, now time.Time) error {
	if chain == nil {
		return errors.New("nil chain")
	}
	fmt.Fprintln(w, "host:", chain.Host)
	fmt.Fprintln(w, "address:", chain.Address)
	fmt.Fprintln(w, "verified:", chain.Verified)
	if chain.VerifyError != "" {
		fmt.Fprintln(w, "verify error:", chain.VerifyError)
	}
	fmt.Fprintln(w, "fetched:", chain.FetchedAt.Format(time.RFC3339))
	for _, link := range chain.Links {
		remaining := link.NotAfter.Sub(now)
		fmt.Fprintf(w, "link %d: %s -> %s, expires %s, remaining %s (%d days)",
			link.Index,
			link.Subject,
			link.Issuer,
			link.NotAfter.Format("2006-01-02"),
			humanDuration(remaining),
			int(remaining.Hours()/24),
		)
		fmt.Fprintln(w)
	}
	return nil
}

func humanDuration(d time.Duration) string {
	if d < 0 {
		return "expired"
	}
	days := int(d.Hours() / 24)
	hours := int(d.Hours()) % 24
	if days > 0 {
		return fmt.Sprintf("%dd%dh", days, hours)
	}
	return fmt.Sprintf("%dh", hours)
}

// ReadTargets scans one target per line, ignoring blanks and # comments.
func ReadTargets(r io.Reader) ([]string, error) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	var targets []string
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		targets = append(targets, line)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read targets: %w", err)
	}
	return targets, nil
}
