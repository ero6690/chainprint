package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"
)

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "chain:", err)
		os.Exit(1)
	}
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("chain", flag.ContinueOnError)
	fs.SetOutput(stderr)
	timeout := fs.Duration("timeout", 10*time.Second, "per-target dial and handshake timeout")
	useStdin := fs.Bool("stdin", false, "read targets from stdin, one per line")
	asJSON := fs.Bool("json", false, "write JSON instead of a table")
	if err := fs.Parse(args); err != nil {
		return err
	}
	targets := fs.Args()
	if *useStdin {
		extra, err := ReadTargets(stdin)
		if err != nil {
			return err
		}
		targets = append(targets, extra...)
	}
	if len(targets) == 0 {
		return errors.New("usage: chain [-timeout 10s] [-stdin] [-json] host[:port] ...")
	}
	chains := make([]*Chain, 0, len(targets))
	for _, target := range targets {
		chain, err := FetchChain(context.Background(), target, *timeout)
		if err != nil {
			return err
		}
		chains = append(chains, chain)
	}
	if *asJSON {
		encoder := json.NewEncoder(stdout)
		encoder.SetIndent("", "  ")
		return encoder.Encode(chains)
	}
	for i, chain := range chains {
		if i > 0 {
			fmt.Fprintln(stdout)
		}
		if err := PrintChain(stdout, chain, time.Now()); err != nil {
			return err
		}
	}
	return nil
}
