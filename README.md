# chainprint

A small TLS inspection utility. It opens a TLS connection to a host, records the peer certificate chain, and prints each link with its issuer, expiry date, and remaining lifetime. Verification is reported separately so expired or misconfigured endpoints can still be inspected.

## Usage

```sh
go run . example.org:443
```

Targets may omit the port, in which case 443 is assumed. Add `-stdin` to read one target per line, or `-json` for machine-readable output.

## Notes

- Chain order follows the peer's presentation order.
- The verification result uses the local system root store and the requested hostname.
- This is a diagnostic tool, not a replacement for a policy-compliant TLS client.
