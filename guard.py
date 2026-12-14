"""Offline, read-only validation of one Docker inspect JSON snapshot.
Not runtime attestation, not a CVE scanner, and not a sandbox.
"""
import argparse
import hashlib
import json
import os
import stat
import sys

VERSION = "0.1.0-rc.5"
MAX_BYTES = 2 * 1024 * 1024
MAX_MEMORY = 128 * 1024 * 1024
MAX_PIDS = 64
MAX_NANO_CPUS = 500_000_000
MAX_SHM = 64 * 1024 * 1024
# Docker's default masked/read-only /proc and /sys paths. A snapshot that
# empties these lists re-exposes sensitive kernel interfaces even with a
# read-only root filesystem, so the strict profile requires them intact
# (additional masked/read-only paths are allowed).
REQUIRED_MASKED_PATHS = frozenset({
    "/proc/acpi", "/proc/asound", "/proc/kcore", "/proc/keys",
    "/proc/latency_stats", "/proc/sched_debug", "/proc/scsi",
    "/proc/timer_list", "/proc/timer_stats", "/sys/firmware",
})
REQUIRED_READONLY_PATHS = frozenset({
    "/proc/bus", "/proc/fs", "/proc/irq", "/proc/sys",
    "/proc/sysrq-trigger",
})
# Logging drivers that can make the daemon send container output to a
# network or socket endpoint, bypassing NetworkMode=none, are rejected.
ALLOWED_LOG_DRIVERS = ("json-file", "local", "none")
# Bounded log rotation: json-file defaults to unlimited size, so an
# explicit bounded max-size is required; the local driver defaults to
# 20m x 5 files, so absence is already bounded but explicit values must
# stay within the same bounds.
MAX_LOG_SIZE = 20 * 1024 * 1024
MAX_LOG_FILES = 5
ALLOWED_LOG_OPTS = frozenset({
    "max-size", "max-file", "compress", "mode", "max-buffer-size",
})

def integer(x):
    return type(x) is int

def empty_list(x):
    return isinstance(x, list) and len(x) == 0

def strict_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result
    def reject(_):
        raise ValueError("non-finite JSON number")
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=reject)

def read_snapshot(path):
    # Open once, no FIFO/device reads, no final symlink following on POSIX.
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_BYTES:
            raise ValueError("expected bounded regular file")
        chunks = bytearray()
        while len(chunks) <= MAX_BYTES:
            block = os.read(fd, min(65536, MAX_BYTES + 1 - len(chunks)))
            if not block:
                break
            chunks.extend(block)
        if len(chunks) > MAX_BYTES:
            raise ValueError("snapshot exceeds size limit")
        return bytes(chunks)
    finally:
        os.close(fd)

def validate(doc):
    if not isinstance(doc, list) or len(doc) != 1 or not isinstance(doc[0], dict):
        raise ValueError("expected docker inspect array of exactly one container")
    item = doc[0]
    h, c = item.get("HostConfig"), item.get("Config")
    if not isinstance(h, dict) or not isinstance(c, dict):
        raise ValueError("missing HostConfig or Config")
    results = []
    def check(name, outcome, explanation):
        results.append({"id": name, "status": "PASS" if outcome is True else "FAIL",
                        "requirement": explanation})
    def optional_empty(k, container_type):
        # Moby v28.0.4 omits zero-valued maps/slices with omitempty.
        # Explicit null is also accepted; other present types are rejected.
        # Capabilities is a supplemental deny-list check, not a top-level
        # HostConfig field in this version.
        return (k not in h or h[k] is None or
                (type(h[k]) is container_type and not h[k]))
    def present_empty(k):
        return k in h and (h[k] is None or empty_list(h[k]) or h[k] == {})
    def int_field_ok(k, allowed):
        return integer(h.get(k)) and h[k] in allowed
    def path_set_ok(k, required):
        v = h.get(k)
        return (isinstance(v, list) and all(isinstance(p, str) for p in v)
                and required.issubset(set(v)))
    def parse_size(v):
        if not isinstance(v, str):
            return None
        v = v.strip().lower()
        mult = 1
        if v and v[-1] in "kmg":
            mult = {"k": 1024, "m": 1024 ** 2, "g": 1024 ** 3}[v[-1]]
            v = v[:-1]
        if not v.isdigit():
            return None
        return int(v) * mult
    def log_config_ok():
        lc = h.get("LogConfig")
        if not isinstance(lc, dict) or lc.get("Type") not in ALLOWED_LOG_DRIVERS:
            return False
        cfg = lc.get("Config")
        if cfg is None:
            cfg = {}
        if not isinstance(cfg, dict) or not set(cfg) <= ALLOWED_LOG_OPTS:
            return False
        if not all(isinstance(v, str) for v in cfg.values()):
            return False
        if lc["Type"] == "none":
            return cfg == {}
        if "compress" in cfg and cfg["compress"] not in ("true", "false"):
            return False
        if "mode" in cfg and cfg["mode"] not in ("blocking", "non-blocking"):
            return False
        if "max-buffer-size" in cfg:
            buf = parse_size(cfg["max-buffer-size"])
            if buf is None or not 0 < buf <= MAX_LOG_SIZE:
                return False
        if "max-file" in cfg:
            if not cfg["max-file"].isdigit() or not 1 <= int(cfg["max-file"]) <= MAX_LOG_FILES:
                return False
        if lc["Type"] == "json-file":
            # Explicit bounded rotation is required for json-file: both
            # max-size (default unlimited) and max-file must be stated.
            if "max-size" not in cfg or "max-file" not in cfg:
                return False
            size = parse_size(cfg["max-size"])
            return size is not None and 0 < size <= MAX_LOG_SIZE
        # local: absent options use its documented bounded default
        # rotation (20m x 5); explicit values were bounded above.
        if "max-size" in cfg:
            size = parse_size(cfg["max-size"])
            return size is not None and 0 < size <= MAX_LOG_SIZE
        return True
    def network_settings_ok():
        # Cross-field consistency and snapshot completeness: a snapshot
        # claiming NetworkMode=none must carry NetworkSettings and must
        # not simultaneously report a bridge network, addresses, gateways
        # or published ports there.
        ns = item.get("NetworkSettings")
        if not isinstance(ns, dict):
            return False
        for k in ("IPAddress", "GlobalIPv6Address", "Gateway", "IPv6Gateway",
                  "LinkLocalIPv6Address", "MacAddress", "Bridge"):
            if ns.get(k) not in (None, ""):
                return False
        for k in ("IPPrefixLen", "GlobalIPv6PrefixLen", "LinkLocalIPv6PrefixLen"):
            if ns.get(k) not in (None, 0):
                return False
        if "Ports" not in ns or ns["Ports"] not in (None, {}):
            return False
        networks = ns.get("Networks")
        if not isinstance(networks, dict) or not set(networks) <= {"none"}:
            return False
        for endpoint in networks.values():
            if endpoint is None:
                continue
            if not isinstance(endpoint, dict):
                return False
            for k in ("IPAddress", "GlobalIPv6Address", "Gateway",
                      "IPv6Gateway", "MacAddress"):
                if endpoint.get(k) not in (None, ""):
                    return False
            for k in ("IPPrefixLen", "GlobalIPv6PrefixLen"):
                if endpoint.get(k) not in (None, 0):
                    return False
            for k in ("Aliases", "DNSNames", "Links"):
                if endpoint.get(k) not in (None, []):
                    return False
            for k in ("IPAMConfig", "DriverOpts"):
                if endpoint.get(k) not in (None, {}):
                    return False
        return True

    m, swap, p, nano = (h.get(k) for k in ("Memory", "MemorySwap", "PidsLimit", "NanoCpus"))
    check("network", h.get("NetworkMode") == "none"
          and all(present_empty(k) for k in ("Links", "Dns", "DnsOptions", "DnsSearch", "ExtraHosts"))
          and log_config_ok() and network_settings_ok(),
          "NetworkMode none; no links/DNS/extra hosts; local-only log driver "
          "with explicit bounded rotation; "
          "NetworkSettings consistent with no network")
    check("memory", integer(m) and 0 < m <= MAX_MEMORY
          and h.get("OomKillDisable") is False
          and int_field_ok("OomScoreAdj", (0,))
          and integer(h.get("MemoryReservation"))
          and 0 <= h["MemoryReservation"] <= m
          and all(k not in h or int_field_ok(k, (0,)) for k in ("KernelMemory", "KernelMemoryTCP")),
          "positive memory cap <= 128 MiB; OOM kill not disabled or shielded")
    check("swap", integer(m) and integer(swap) and 0 < m == swap,
          "MemorySwap equals positive Memory")
    check("pids", integer(p) and 0 < p <= MAX_PIDS and present_empty("Ulimits"),
          "positive PID limit <= 64; no custom ulimits")
    check("cpu", integer(nano) and 0 < nano <= MAX_NANO_CPUS
          and all(int_field_ok(k, (0,)) for k in
                  ("CpuPeriod", "CpuQuota", "CpuRealtimePeriod", "CpuRealtimeRuntime"))
          and integer(h.get("CpuShares")) and 0 <= h["CpuShares"] <= 1024
          and all(h.get(k) in (None, "") and k in h for k in ("CpusetCpus", "CpusetMems")),
          "NanoCpus <= 500 million and positive; no alternate quota/realtime CPU allocation")
    check("privileged", h.get("Privileged") is False, "Privileged false")
    check("readonly", h.get("ReadonlyRootfs") is True
          and path_set_ok("MaskedPaths", REQUIRED_MASKED_PATHS)
          and path_set_ok("ReadonlyPaths", REQUIRED_READONLY_PATHS),
          "read-only root filesystem; default masked and read-only /proc+/sys paths intact")
    drops, adds = h.get("CapDrop"), h.get("CapAdd")
    check("capabilities", isinstance(drops, list) and drops == ["ALL"] and
          "CapAdd" in h and (adds is None or empty_list(adds))
          and optional_empty("Capabilities", list),
          "drop ALL; no added capabilities")
    opts = h.get("SecurityOpt")
    check("security_opt", isinstance(opts, list) and len(opts) == 1 and
          opts[0] in ("no-new-privileges", "no-new-privileges:true", "no-new-privileges=true")
          and optional_empty("Sysctls", dict) and optional_empty("Annotations", dict)
          and "AppArmorProfile" in item
          and item["AppArmorProfile"] in ("", "docker-default"),
          "only explicit no-new-privileges; no sysctls, runtime annotations "
          "or unconfined AppArmor profile")
    check("user", c.get("User") == "65534:65534"
          and present_empty("GroupAdd") and h.get("UsernsMode") == "",
          "explicit numeric UID/GID 65534; no supplementary groups; "
          "user namespace not shared with host")
    check("namespaces", h.get("PidMode") == "" and h.get("IpcMode") in ("private", "none") and
          h.get("UTSMode") == "" and h.get("CgroupnsMode") == "private"
          and h.get("CgroupParent") in (None, "") and "CgroupParent" in h
          and h.get("Isolation") in (None, "", "default") and "Isolation" in h,
          "no host PID/IPC/UTS/cgroup sharing; cgroup namespace private; "
          "no custom cgroup parent")
    # Deny all externally supplied mounts, volumes, devices and runtime socket access.
    # Docker's ordinary implicit system mounts are not a claim checked here.
    shm = h.get("ShmSize")
    check("mounts", empty_list(item.get("Mounts"))
          and all(present_empty(k) for k in ("Binds", "VolumesFrom"))
          and optional_empty("Mounts", list) and optional_empty("Tmpfs", dict)
          and "Volumes" in c and c["Volumes"] in (None, {})
          and integer(shm) and 0 < shm <= MAX_SHM
          and h.get("VolumeDriver") in (None, "") and "VolumeDriver" in h
          and optional_empty("StorageOpt", dict),
          "no configured binds, mounts, inherited or anonymous volumes or tmpfs; "
          "/dev/shm bounded to 64 MiB")
    check("devices", all(present_empty(k) for k in
                         ("Devices", "DeviceRequests", "DeviceCgroupRules")),
          "no explicit device mappings/requests/rules")
    rp = h.get("RestartPolicy")
    check("runtime", h.get("Runtime") == "runc"
          and h.get("InitPath") in (None, "")
          and isinstance(rp, dict) and rp.get("Name") in ("no", "")
          and rp.get("MaximumRetryCount") == 0
          and type(rp.get("MaximumRetryCount")) is int,
          "allow only explicitly reported runc runtime; no custom init path; "
          "restart policy 'no' (one-shot profile, no daemon resurrection)")
    # Prevent outside entry points even if they appear inconsistent with network=none.
    check("ports", h.get("PublishAllPorts") is False and "PortBindings" in h and
          h["PortBindings"] in (None, {})
          and c.get("ExposedPorts") in (None, {}),
          "no host port publishing or exposed ports")
    return results

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", help="local docker inspect JSON; use synthetic fixture for demo")
    parser.add_argument("--synthetic", action="store_true", help="explicitly label fixture evidence")
    parser.add_argument("--version", action="version", version=VERSION)
    a = parser.parse_args(argv)
    report = {"version": VERSION,
              "scope": "SYNTHETIC_FIXTURE" if a.synthetic else "UNVERIFIED_INSPECT_SNAPSHOT",
              "runtime_attestation": False, "checks": []}
    try:
        raw = read_snapshot(a.snapshot)
        report["input_sha256"] = hashlib.sha256(raw).hexdigest()
        report["checks"] = validate(strict_json(raw))
        report["status"] = "PASS" if all(x["status"] == "PASS" for x in report["checks"]) else "FAIL"
        code = 0 if report["status"] == "PASS" else 2
    except (OSError, ValueError, UnicodeError, RecursionError, MemoryError):
        # Never echo untrusted JSON, filenames, environment variables or exception payloads.
        report["status"] = "INVALID_INPUT"
        code = 3
    try:
        print(json.dumps(report, indent=2, sort_keys=True))
    except BrokenPipeError:
        return 3
    return code

if __name__ == "__main__":
    sys.exit(main())
