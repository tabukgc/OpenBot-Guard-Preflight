# Contributing

A good change includes:

- a reproducible synthetic fixture showing the problem and the expected
  per-check statuses (never a raw `docker inspect` file, credentials,
  private source, or real customer data);
- regression tests, with the full suite green under both
  `python3 -m unittest discover -s tests` and the same command with `-O`;
- documentation of any profile change and its compatibility effect
  (which previously passing snapshots now fail, and why);
- fail-closed behavior for missing, mistyped, or inconsistent fields;
- no runtime-security claims derived from snapshots alone.

Profile changes that widen what passes require explicit maintainer review
of the bypass they might open. No paid CI, analytics, or artificial usage
incentives. Contributions are offered under the project Apache-2.0 license.
