package main

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestNormalizeAddress(t *testing.T) {
	cases := []struct {
		name    string
		input   string
		host    string
		address string
		wantErr bool
	}{
		{name: "default port", input: "example.org", host: "example.org", address: "example.org:443"},
		{name: "explicit port", input: "example.org:8443", host: "example.org", address: "example.org:8443"},
		{name: "ipv6", input: "[::1]:443", host: "::1", address: "[::1]:443"},
		{name: "url rejected", input: "https://example.org", wantErr: true},
		{name: "empty rejected", input: "", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			host, address, err := normalizeAddress(tc.input)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("normalizeAddress(%q) expected error", tc.input)
				}
				return
			}
			if err != nil {
				t.Fatalf("normalizeAddress(%q) error = %v", tc.input, err)
			}
			if host != tc.host || address != tc.address {
				t.Fatalf("normalizeAddress(%q) = (%q, %q), want (%q, %q)", tc.input, host, address, tc.host, tc.address)
			}
		})
	}
}

func TestReadTargets(t *testing.T) {
	input := "# endpoints\n\nexample.org:443\nrpc.example.net\n"
	got, err := ReadTargets(strings.NewReader(input))
	if err != nil {
		t.Fatalf("ReadTargets() error = %v", err)
	}
	want := []string{"example.org:443", "rpc.example.net"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ReadTargets() = %#v, want %#v", got, want)
	}
}

func TestPrintChain(t *testing.T) {
	now := time.Date(2025, 1, 1, 12, 0, 0, 0, time.UTC)
	chain := &Chain{
		Host:      "example.org",
		Address:   "example.org:443",
		FetchedAt: now,
		Verified:  true,
		Links: []Link{{
			Index:     1,
			Subject:   "CN=example.org",
			Issuer:    "CN=Test CA",
			NotBefore: now.Add(-24 * time.Hour),
			NotAfter:  now.Add(48 * time.Hour),
			DNSNames:  []string{"example.org"},
			IsCA:      false,
			Serial:    "1",
		}},
	}
	var out bytes.Buffer
	if err := PrintChain(&out, chain, now); err != nil {
		t.Fatalf("PrintChain() error = %v", err)
	}
	text := out.String()
	for _, want := range []string{"example.org", "CN=example.org", "CN=Test CA", "2d0h", "verified"} {
		if !strings.Contains(text, want) {
			t.Fatalf("PrintChain() output missing %q: %q", want, text)
		}
	}
}

func TestHumanDuration(t *testing.T) {
	cases := []struct {
		duration time.Duration
		want     string
	}{
		{duration: 48 * time.Hour, want: "2d0h"},
		{duration: 36 * time.Hour, want: "1d12h"},
		{duration: 5 * time.Hour, want: "5h"},
		{duration: -time.Hour, want: "expired"},
	}
	for _, tc := range cases {
		if got := humanDuration(tc.duration); got != tc.want {
			t.Fatalf("humanDuration(%s) = %q, want %q", tc.duration, got, tc.want)
		}
	}
}
