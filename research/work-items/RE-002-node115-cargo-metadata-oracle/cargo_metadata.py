"""Recompute the `-C metadata` value cargo 1.95.0 passes to rustc for a crates.io package (pure Python).

The value hashes the package id, features, the whole release profile, LTO mode, target, `rustc -vV` and the
metadata of every dependency unit. rustc mixes it into each TypeId, so a TypeId constant stored in #115 checks
all of these inputs at once. Field order follows cargo commit f2d3ce0bd, `compute_metadata`.
"""
import json, os, struct, subprocess, sys

MASK = (1 << 64) - 1
URL = "https://github.com/rust-lang/crates.io-index"
RUSTC_VV = ["rustc 1.95.0 (59807616e 2026-04-14)", "binary: rustc",
            "commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860", "commit-date: 2026-04-14",
            "host: x86_64-unknown-linux-gnu", "release: 1.95.0", "LLVM version: 22.1.2"]


def _rot(x, n):
    return ((x << n) | (x >> (64 - n))) & MASK


def sip13_128(data):
    """SipHash-1-3 with 128-bit output and zero keys (rustc-stable-hash 0.1.2)."""
    a, b = 0x736f6d6570736575, 0x646f72616e646f6d ^ 0xee
    c, d = 0x6c7967656e657261, 0x7465646279746573

    def rounds(n):
        nonlocal a, b, c, d
        for _ in range(n):
            a = (a + b) & MASK; c = (c + d) & MASK
            b = _rot(b, 13) ^ a; d = _rot(d, 16) ^ c; a = _rot(a, 32)
            c = (c + b) & MASK; a = (a + d) & MASK
            b = _rot(b, 17) ^ c; d = _rot(d, 21) ^ a; c = _rot(c, 32)
    full = len(data) // 8 * 8
    tail = int.from_bytes(data[full:], "little") | (len(data) & 0xff) << 56
    for (word,) in list(struct.iter_unpack("<Q", data[:full])) + [(tail,)]:
        d ^= word; rounds(1); a ^= word
    c ^= 0xee; rounds(3); low = a ^ b ^ c ^ d
    b ^= 0xdd; rounds(3)
    return low, a ^ b ^ c ^ d


def _s(text):
    return text.encode() + b"\xff"


def _n(value):
    return struct.pack("<Q", value)


def profile_bytes(kind):
    """kind: rel (normal crate), host (build script, proc macro and their deps), run / runhost (running build.rs)."""
    run = kind.startswith("run")
    out = _s("0" if kind.endswith("host") else "3")          # opt-level
    out += b"\x01\x00" if run else b"\x02" + _s("thin")      # lto: Bool(false) or Named("thin")
    out += b"\x00" * 4                                      # codegen-backend, codegen-units, debuginfo, split-debuginfo
    out += b"\x00" + (b"\x00" if run else b"\x01") + b"\x00"  # debug-assertions, overflow-checks, rpath
    out += b"\x00\x00\x01" + _s("debuginfo" if run else "symbols")  # incremental, panic=unwind, strip
    return out + _n(0) + b"\x00"                            # rustflags, trim-paths


def prefix(name, version, features, profile, mode, lto, kind, target):
    """The hashed bytes before the dependency list."""
    core = version.split("+")[0].split("-")[0]
    build = version.split("+")[1] if "+" in version else ""
    pre = version.split("+")[0][len(core) + 1:]
    out = b"\x02" + _s(name) + b"".join(_n(int(x)) for x in core.split(".")) + _s(pre) + _s(build)
    out += b"\x02" + _s(URL)                                # SourceKind::Registry
    out += _n(len(features)) + b"".join(map(_s, features)) + profile_bytes(profile)
    out += b"\x06" if mode == "run" else b"\x01"             # CompileMode
    out += {"bc": b"\x02", "both": b"\x03", "obj": b"\x04"}[lto]
    out += _n(0) + _s(target)                               # CompileKind::Host
    types = {"lib": 1, "rlib": 2, "proc": 6}
    out += b"\x00" + _n(1) + bytes([types[kind]]) if kind in types else b"\x06"
    return out + b"".join(map(_s, RUSTC_VV)) + b"\x00"


def metadata(name, version, features, profile, mode, lto, kind, target, deps):
    """deps: the metadata values (ints) of the dependency units."""
    out = prefix(name, version, features, profile, mode, lto, kind, target) + _n(len(deps)) + b"".join(map(_n, sorted(deps)))
    low, high = sip13_128(out)
    return (low * 3 + high) & MASK


def evaluate(lines):
    """Tab-separated units, dependencies first -> {unit id: metadata as 16 hex digits}."""
    values = {}
    for line in lines:
        uid, name, ver, feats, prof, mode, lto, kind, target, deps = line.rstrip("\n").split("\t")
        values[uid] = metadata(name, ver, [f for f in feats.split(",") if f], prof, mode, lto, kind, target,
                               [values[d] for d in deps.split(",") if d])
    return {k: f"{v:016x}" for k, v in values.items()}


def unit_graph(directory):
    env = dict(os.environ, __CARGO_TEST_CHANNEL_OVERRIDE_DO_NOT_USE_THIS="nightly")
    run = subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--unit-graph", "-Zunstable-options"],
                         cwd=directory, env=env, capture_output=True, text=True)
    if run.returncode:
        raise SystemExit(run.stderr[-2000:])
    return json.loads(run.stdout)


def units(graph):
    """cargo unit graph -> the lines `evaluate` reads (the workspace binary itself is left out)."""
    sys.setrecursionlimit(10000)
    nodes, order, seen, lto = graph["units"], [], set(), {}

    def visit(i):
        if i not in seen:
            seen.add(i)
            for dep in nodes[i]["dependencies"]:
                visit(dep["index"])
            order.append(i)

    def calculate(i, parent):
        kind = nodes[i]["target"]["kind"][0]
        new = "obj" if kind in ("custom-build", "proc-macro") else "run" if kind == "bin" else \
            "bc" if parent == "run" else parent
        old = lto.get(i)
        new = new if old in (None, new) else "both"
        if new != old:
            lto[i] = new
            for dep in nodes[i]["dependencies"]:
                calculate(dep["index"], new)

    for root in graph["roots"]:
        visit(root)
        calculate(root, "run")
    out = []
    for i in order:
        node = nodes[i]
        kind = node["target"]["kind"][0]
        if kind == "bin":
            continue
        base, tag = node["pkg_id"].split("\x23")
        name, version = tag.split("@") if "@" in tag else (base.split("/")[-1], tag)
        run = node["mode"] == "run-custom-build"
        host = node["profile"]["opt_level"] == "0"
        out.append("\t".join([str(i), name, version, ",".join(node["features"]),
                              ("run" if run else "") + ("host" if host else "" if run else "rel"),
                              "run" if run else "build", lto[i],
                              {"custom-build": "cb", "proc-macro": "proc"}.get(kind, kind), node["target"]["name"],
                              ",".join(str(dep["index"]) for dep in node["dependencies"])]))
    return out


if __name__ == "__main__":
    lines = units(unit_graph(sys.argv[1]))
    values = evaluate(lines)
    for line in lines:
        row = line.split("\t")
        print(values[row[0]], row[5], row[1], row[2], row[3])
