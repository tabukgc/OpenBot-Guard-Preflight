# Validation scope and future checks

- RC.5 is a prerelease, not a production security boundary.
- Public synthetic Docker 28.0.4 run: 16 runtime checks passed; a negative
  container was inspected but never started. The checker validates both
  sanitized public snapshots locally.
- The synthetic Alpine image scan was clean on the recorded Trivy database
  date. No promise of future CVE absence; scan the actual runtime and host
  separately. The project distributes Python source, not a runtime image.
- Other Docker versions have not been validated live.
- Community adoption is not established. Report only verifiable usage.

The final independent public gate also scanned a minimal Alpine Python
3.14.11 runtime and reported zero findings (Trivy v0.77.0, database
2026-12-14); only the runtime version command was executed after the scan.
The source tests ran locally on Python 3.12.16. See the README for the
public run and scope.
