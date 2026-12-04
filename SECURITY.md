# Security

## Supported versions

`1.x` receives security fixes.

## Reporting a vulnerability

Do not open a public issue for a vulnerability in Kestrel itself. Report it
privately to the maintainer listed on the repository profile, with:

- affected version and command,
- the smallest reproducer,
- impact and any evidence of secret exposure.

Never include real API keys in a report. Kestrel redacts known secret patterns,
but a report should still use fake keys.

## Scope and authorized use

Kestrel is a testing tool. Run it only against systems you own or have explicit
written authorization to test. The `scope.yaml` gate (`authorized: true`,
operator identity, allowlisted hosts) is enforced before any request is sent.

The included fixtures are intentionally vulnerable and bind to loopback by
default. Do not expose them on a public interface.
