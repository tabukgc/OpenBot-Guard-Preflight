# Threat model — GuardPreflight 0.1.0-rc.5

## Assets and trust boundary

The tool protects one decision: "does this saved snapshot match the strict
15-check profile?" It runs locally, offline, with the invoking user's
privileges, and reads exactly one user-supplied file. The snapshot, its
filename, and the filesystem path are untrusted. The Docker daemon, image,
kernel, and host are outside the boundary: the tool never contacts them
and cannot attest their state.

## Threats and controls

| Threat | Control | Evidence |
|---|---|---|
| Malformed/hostile JSON (duplicate keys, NaN/Infinity, deep nesting, huge integers, invalid UTF-8, trailing data) | Strict parser rejecting duplicates and non-finite constants; parser errors map to `INVALID_INPUT` exit 3 without echoing input | Unit + CLI tests incl. 200k-deep nesting |
| Oversized input / resource exhaustion | 2 MiB cap enforced by `fstat` and by bounded reads even if the file grows after `fstat` | File-guard tests |
| FIFO/device/directory/symlink input (hangs, special files) | Single `os.open` with `O_NOFOLLOW`+`O_NONBLOCK` (POSIX), regular-file check on the opened descriptor | File-guard tests |
| Type confusion (bool/float/string where int required, missing fields) | Exact `type(x) is int`, explicit presence requirements, fail-closed per check | Mutation tests |
| Policy bypass via unchecked Docker fields (GroupAdd, UsernsMode, Masked/ReadonlyPaths, log drivers, ShmSize, Config.Volumes, sysctls, ulimits, OOM, alternate CPU quota, annotations, cgroup parent, init path, AppArmor, exposed ports, inconsistent NetworkSettings) | Each field validated inside the 15 checks (rc.2); absence of required hardening fields fails; documented zero-value optional fields are excepted | 23 added attack mutations + consistency tests, all reproduced as PASS on rc.1 before the fix |
| Secret leakage through output | Report contains only fixed strings, statuses, version, scope, and the input SHA-256; exceptions and filenames are never echoed | No-echo tests |
| Command injection / code execution | No shell, subprocess, network, eval/exec, or third-party imports in `guard.py` (stdlib: argparse, hashlib, json, os, stat, sys) | AST import scan |
| Disk exhaustion via unbounded container logs; daemon resurrection via restart policy; incomplete snapshot sections hiding contradictions | Bounded log rotation required (json-file explicit max-size/max-file; local bounded default), RestartPolicy must be `no`, NetworkSettings/AppArmorProfile/Config.Volumes presence required, gateway/MAC/prefix consistency checked | Regression and consistency tests |
| False assurance from fabricated/stale snapshot | Scope is always `UNVERIFIED_INSPECT_SNAPSHOT` (or `SYNTHETIC_FIXTURE`); `runtime_attestation` is always false; docs state PASS ≠ safe | CLI label tests |

## Residual risks (not controlled)

- A fabricated snapshot that is internally consistent will PASS; only a
  trusted capture path plus live enforcement checks could change that.
- Parent-directory symlinks in the supplied path are followed (only the
  final component is `O_NOFOLLOW`); the invoking user chooses the path.
- Fields outside the profile (image, command/entrypoint, environment,
  labels, healthcheck, TTY/stdin attachment, umask,
  daemon defaults, seccomp profile contents beyond `SecurityOpt`
  exclusivity) are not evaluated.
- Docker-version differences in inspect fields may cause false rejects
  (fail-closed) or, for fields a future version adds, unreviewed gaps.
- The tool does not ship an interpreter, OS or image. Scan and patch your
  chosen runtime separately; the public synthetic image scan is not a
  scan of the user's host or a guarantee of absence of vulnerabilities.
