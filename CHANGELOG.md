# Change log

## 0.1.0-rc.5 — 2026-12-14
- Independent offline strict Docker snapshot checker; Apache-2.0.
- Corrected Docker 28.0.4 optional zero-value field compatibility based on
  Moby types; exact empty map/slice types. Legacy InitPath accepted only
  when absent or empty.
- 79 regression tests, including two sanitized public synthetic-container
  snapshots; compliant 15/15 and negative rejected.
- Prior synthetic Docker runtime checks: 16/16. Trivy scan of the pinned
  Alpine test image: zero reported findings on the recorded DB date.
  Earlier Python image scans failed the security gate.
- Retains the strict 15-check profile, bounded log rotation, restart policy
  checks, completeness and consistency checks, and offline operation.
- No production or runtime attestation claim.
- Final synthetic/public gate: 16/16 live checks repeated, synthetic Alpine
  and separately built Alpine Python 3.14.11 runtime scans both reported
  zero findings. No runtime image distributed.
