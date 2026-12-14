# Security policy

Scope: `guard.py` (0.1.0-rc.5) and its documented snapshot profile.

## Reporting

If GitHub private vulnerability reporting is available, use it. Otherwise
open a public issue asking the maintainer for a private reporting channel,
without revealing vulnerability details, secrets, or exploit data.
There is no promised response time.
Include a minimal sanitized reproduction
(synthetic fixture preferred), tool version, Python version, and
expected/actual exit codes. **Never attach a raw `docker inspect` file** —
it can contain secret environment variables and host paths. Do not test
systems you do not own or lack authorization to test.

## Responsible disclosure

Please allow the maintainer a reasonable period to reproduce, fix, and
release before public disclosure. Coordinated disclosure is preferred;
credit is given only with the reporter's consent. There is no bug-bounty
program and no payment is offered or implied.

## Security boundaries

Treat every snapshot as untrusted input. A PASS means the 15 documented
field groups matched the strict profile in that file; it is not runtime
attestation, not proof of kernel/cgroup enforcement, and not a statement
that the container, image, daemon, or host is safe. See
[THREAT_MODEL.md](THREAT_MODEL.md) for controls and residual risks.
