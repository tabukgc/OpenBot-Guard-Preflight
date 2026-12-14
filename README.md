# GuardPreflight — release candidate 0.1.0-rc.5

An independent, offline configuration gate for a **single hardened Docker
container profile**. It evaluates a saved Docker inspect JSON snapshot
against 15 strict checks and emits JSON with a SHA-256 input fingerprint
and an automation-friendly exit code. It is not a sandbox, live
attestation, CVE scanner, or a CopilotKit product, and it does not make a
container safe.

Arabic guide: [docs/README.ar.md](docs/README.ar.md) ·
Security policy: [SECURITY.md](SECURITY.md) ·
Threat model: [THREAT_MODEL.md](THREAT_MODEL.md) ·
Contributing: [CONTRIBUTING.md](CONTRIBUTING.md)

## Quick start (no Docker, API key, installation, network, or third-party packages)

Python 3.10+ recommended; tested on CPython 3.12.3 (Linux x86_64) for
rc.2-rc.4 and 3.12.16 for rc.1. Standard library only.

```sh
python3 guard.py examples/hardened.synthetic.json --synthetic   # exit 0, 15/15 PASS
python3 guard.py examples/unsafe.synthetic.json --synthetic     # exit 2, 0/15 PASS
python3 -m unittest discover -s tests -v                        # 79 tests
python3 -O -m unittest discover -s tests -v                     # 79 tests
```

The hardened and unsafe examples are constructed fixtures. The two Docker 28.0.4 examples are sanitized snapshots of synthetic containers from a public test run. Exit codes: 0 = all checks met,
2 = policy violation (argparse usage errors are also 2),
3 = invalid/unreadable snapshot. Reports never print snapshot values.

## Optional: inspect a container you own

On a machine with a local Docker daemon and a container you own or are
authorized to inspect:

```sh
umask 077
docker container inspect YOUR_OWN_CONTAINER_ID > inspect.private.json
python3 guard.py inspect.private.json
```

The tool never talks to the Docker socket and never pulls, starts, builds,
or scans anything. **Raw inspect output can contain secret environment
variables and host paths — do not upload it.** A manually supplied file
may be fabricated, stale, or inconsistent; a matching hash does not
authenticate the daemon or prove enforcement, so output scope remains
`UNVERIFIED_INSPECT_SNAPSHOT` even for real captured data. A limited public Docker experiment confirmed 16 runtime checks for a synthetic container; the checker itself is offline. Inspect output from other Docker versions may be rejected by the strict profile
and must be reviewed manually. No iPad/iPhone Docker runtime support is
claimed.

## Strict supported profile (15 checks)

Network `none` with no links/DNS/extra hosts, a local-only log driver
(`json-file`/`local`/`none`) with bounded rotation (json-file requires
explicit `max-size` ≤20 MiB and explicit `max-file` ≤5; local may rely on its
documented bounded default), and complete `NetworkSettings` consistent
with no network (no addresses, gateways, MAC, or ports); memory cap ≤128 MiB with OOM-kill not disabled or shielded;
zero additional swap; pids ≤64 and no custom ulimits; CPU ≤0.5 via
NanoCpus with no alternate quota/realtime allocation; not privileged;
read-only root filesystem with Docker's default masked/read-only
`/proc`+`/sys` paths intact; drop ALL capabilities, add none; only
explicit `no-new-privileges`, no sysctls, runtime annotations, or
unconfined AppArmor profile; explicit UID/GID 65534 with no supplementary
groups and no host user namespace; private PID/IPC/UTS/cgroup namespaces
and no custom cgroup parent; no binds, mounts, volumes (including
anonymous `Config.Volumes`), tmpfs, or volume driver, and `/dev/shm`
bounded to 64 MiB; no devices; `runc` runtime with no custom init path and restart policy `no`
(one-shot profile — no daemon resurrection or crash-loop retries);
no published or exposed ports. Snapshot sections the profile relies on
(`NetworkSettings`, `AppArmorProfile`, `Config.Volumes`) must be present. Documented optional zero-value fields may be absent.

These are conservative project defaults, not a CIS compliance claim. The
checker intentionally rejects other topologies (including the historical
two-container shared-namespace fixture). It does not analyze image
provenance, daemon policy, kernel state, process behavior, environment
variables, command/entrypoint, labels, or healthchecks.

## Contents

- `guard.py` — standalone checker, standard library only
- `examples/` — synthetic fixtures and publicly logged sanitized test snapshots
- `tests/` — 79 regression and negative tests
- `docs/` — Arabic guide and validation scope
- `THREAT_MODEL.md` — boundaries and residual risks

## License

Apache-2.0; see [LICENSE](LICENSE). GuardPreflight is an independent project,
not affiliated with or endorsed by CopilotKit/OpenBot or Docker.

## Live Docker evidence

Validated against real Docker 28.0.4 allowlist snapshots
(`examples/live-docker-28.0.4-*.json`): the compliant snapshot passes
15/15 (exit 0) and the negative snapshot fails (exit 2). Fields Docker
serializes with `omitempty` (e.g. Sysctls, Annotations, Mounts, Tmpfs,
StorageOpt, KernelMemory/TCP, Config.ExposedPorts) may be
absent, which is their canonical empty encoding; present non-empty or
wrong-typed values for those fields fail closed. The legacy InitPath field is not in the v28.0.4 HostConfig schema; if supplied, only null or an empty string is accepted. See [Moby HostConfig](https://github.com/moby/moby/blob/v28.0.4/api/types/container/hostconfig.go) and [Moby Config](https://github.com/moby/moby/blob/v28.0.4/api/types/container/config.go).

Public synthetic [Docker test run](https://github.com/tabukgc/OpenBot-Guard-Preflight/actions/runs/49375937007). This is not runtime attestation or evidence of adoption.

### Runtime scan evidence

The public [final pre-publication run](https://github.com/tabukgc/OpenBot-Guard-Preflight/actions/runs/49378415665)
repeated the 16 Docker checks and scanned both the synthetic Alpine image
and a separate Python 3.14.11 runtime image built from signed Alpine
packages: zero findings reported for both by Trivy v0.77.0 using the
2026-12-14 vulnerability database. The earlier official Python slim
image failed the gate and was not used. The checker source was tested
locally on Python 3.12.16, not in that scanned runtime image. No image is
distributed or included with this project. Scan results are point-in-time,
not a guarantee of future safety.
