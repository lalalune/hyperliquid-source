"""Static RE-009 comparison of the line count watcher thread of #115 and of the check that it repeats."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parents[2] / "research/work-items"
SPEC = importlib.util.spec_from_file_location("maintenance", ITEMS / "RE-009-node115-abci-maintenance-thread/record.py")
prior = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(prior)
base, require, sha = prior.base, prior.require, prior.sha

PROBE = HERE / "probe"
SHORT = "9backtrace28__rust_begin_short_backtrace17h"
WATCH = "5watch5watch28_$u7b$$u7b$closure$u7d$$u7d$17h"
CHECK, READ = "4base11check_lines17h", "4base19read_file_to_string17h"
# variant: {role: (symbol token, #115 body)}
VARIANTS = {
    "watch": {"watch_thread": (WATCH, 0x2C7D950), "watch_entry": (SHORT, 0x2C7BB80),
              "watch_call": ("15spawn_unchecked28_$u7b$$u7b$closure$u7d$$u7d$28_$u7b$$u7b$closure$u7d$$u7d$17h", 0x2D47E30),
              "path_drop": (prior.ARC, 0x5A8BD70), "check_lines": (CHECK, 0x1563BC0)},
    "reader": {"read_file_to_string": (READ, 0x1502320)},
}
CODE = {0x2C7BB40: SHORT, 0x150CAF0: "12trim_matches17h", 0x1502420: "19read_file_to_string28_$u7b$$u7b$closure$u7d$$u7d$17h",
        0x15EBBA0: "$RF$T$u20$as$u20$core..fmt..Display$GT$3fmt17h"}
GOT = {
    0x64E7288: (0x5A8BD70, prior.ARC), 0x64E1218: (0x1563BC0, CHECK), 0x64E09D8: (0x1502320, READ),
    0x64E0958: (0x1500E50, "4base12file_n_lines17h"), 0x64E09C0: (0x5CA4940, "3std2fs14read_to_string5inner"),
    0x64DF498: (0x141E264, "7raw_vec12handle_error"), 0x64DF6E8: (0x141E3A0, "3fmt6format12format_inner"),
    0x64DF9F0: (0x5C87D50, "4sync4once5futexNtB5_4Once4call"), 0x64E01F8: (0x5BB59D0, "8RawMutex9lock_slow17h"),
    0x64E0F38: (0x5BB5650, "8RawMutex11unlock_slow17h"), 0x64E11F0: (0x5C754DA, "9panicking13assert_failedll"),
}
ARGUMENTS, INITIALIZER, ONCE = 0x64F01C0, 0x1568DE0, 0x63FE250
CALLS = {0x63FE4B0: (388, 11), 0x63FE4C8: (391, 29)}  # caller locations in base/src/u.rs
STD = {0x63FE278: (219, 20), 0x64C3BC8: (581, 17)}
TEMPLATE, EINTR = 0x4388E5, 0x459E70


def location(read, follow):
    """Path, line and column of a `core::panic::Location`."""
    _, size, line, column = struct.unpack("<QQII", read(24))
    path = follow(size)
    require(path[-3:] == b".rs", path)
    return path.decode(), (line, column)


def bind_constant(target, objects, unit, field, va):
    obj, index, value = prior.data(objects, unit[0], *field[3:])
    raw = obj.read(index)[value:]
    inner = {p - value: f for p, *f in prior.fields(obj, index) if p >= value}
    if va == ARGUMENTS:
        require("ARGUMENTS" in field[3] and raw[:32] == target.read(va, 32) == bytes(24) + struct.pack("<Q", 3), hex(va))
        require(0 in inner and "FnOnce9call_once" in inner[0][2] and target.relative[va] == INITIALIZER, hex(va))
        return dict(lazy_static=hex(va), initializer=hex(INITIALIZER), initializer_matched=False)
    if va == ONCE:
        require(raw[:24] == target.read(va, 24) == struct.pack("<QQQ", 0, 8, 8), hex(va))
        require("FnOnce40call_once" in inner[24][2] and "15call_once_force28_" in inner[32][2], inner)
        return dict(vtable=[hex(target.relative[va + 24]), hex(target.relative[va + 32])])
    if va == TEMPLATE:
        size = raw.index(0)
        require(raw[:size + 1] == target.read(va, size + 1) and raw[2:size] == b".tolerance", raw[:size + 1])
        return dict(constant=raw[2:size].decode())
    if va == EINTR:
        require(raw[:4] == target.read(va, 4) == struct.pack("<i", 4), hex(va))
        return dict(constant=4)
    require(va in CALLS or va in STD, (hex(va), field))

    def text(size):
        _, add, _, at, start = inner[0]
        return obj.read(at)[start + add:start + add + size]
    path, place = location(lambda n: raw[:n], text)
    native, at = location(lambda n: target.read(va, n), lambda n: target.read(target.relative[va], n))
    if va in STD:
        require((path, place) == (native, at) and at == STD[va], (path, place, native, at))
        return dict(location="%s:%d:%d" % (native, *at))
    require((native, at) == ("base/src/u.rs", CALLS[va]), (native, at))
    # The probe has its own file name and lines, so this constant is not equal and is recorded as such.
    return dict(location="%s:%d:%d" % (native, *at), constant_equal=False)


def stable(symbol):
    """Symbol without its hashes, which depend on the path of the checkout."""
    return re.sub(r"17h[0-9a-f]{16}E$|[0-9a-f]{32}", "", symbol.split(".llvm.")[0])


def configure():
    prior.ROLES = {role: (token, (start,)) for roles in VARIANTS.values() for role, (token, start) in roles.items()}
    prior.CODE, prior.GOT = {**prior.CODE, **CODE}, {**prior.GOT, **GOT}
    prior.IMPORTED = prior.IMPORTED | {"memcpy", "clock_nanosleep"}
    prior.bind_constant, prior.stable = bind_constant, stable


def dependencies(out):
    """parking_lot 0.12.3 and anyhow 1.0.86 from the sources vendored in this repository. The cargo home is empty."""
    shutil.rmtree(out, ignore_errors=True)
    (out / "manifest/src").mkdir(parents=True)
    (out / "manifest/src/lib.rs").write_text("")
    net, own = base.ROOT / "src/net-utils/vendor", base.ROOT / "src/node115-base/vendor"
    lines = ["[workspace]", "[package]", 'name = "probe"', 'version = "0.0.0"', 'edition = "2024"', "[dependencies]",
             'parking_lot = { path = "%s" }' % (net / "parking_lot-0.12.3"), 'anyhow = { path = "%s" }' % (own / "anyhow-1.0.86"), "[patch.crates-io]"]
    lines += ['%s = { path = "%s" }' % (n.rsplit("-", 1)[0], net / n) for n in (
        "cfg-if-1.0.5", "libc-0.2.191", "lock_api-0.4.14", "parking_lot_core-0.9.12", "scopeguard-1.2.0", "smallvec-1.16.6")]
    (out / "manifest/Cargo.toml").write_text("\n".join(lines) + "\n")
    profile = dict(PANIC="unwind", LTO="thin", CODEGEN_UNITS="16", OPT_LEVEL="3", OVERFLOW_CHECKS="true", STRIP="none", DEBUG="0")
    with tempfile.TemporaryDirectory() as home:
        env = {**os.environ, "CARGO_HOME": home, **{"CARGO_PROFILE_RELEASE_" + k: v for k, v in profile.items()}}
        subprocess.run(["cargo", "+1.95.0", "build", "-q", "--release", "--offline", "--target-dir", out, "--manifest-path",
                        out / "manifest/Cargo.toml"], cwd=base.ROOT, check=True, env=env, stderr=subprocess.DEVNULL)


def rustc(out, variant, deps, sources=PROBE):
    """Two libraries, then a linked static library for a position-independent executable."""
    shutil.rmtree(out, ignore_errors=True)
    (out / "thread").mkdir(parents=True)
    flags = ["--check-cfg", "cfg(reader)", *(["--cfg", "reader"] if variant == "reader" else []),
             "-L", "dependency=%s" % deps, "-L", "dependency=%s" % out]
    for name in ("parking_lot", "anyhow"):
        path, = deps.glob("lib%s-*.rlib" % name)
        flags += ["--extern", "%s=%s" % (name, path)]
    for name in ("base", "up"):
        subprocess.run([*base.BASE, *flags, "--crate-type=rlib", "--crate-name", name, "-Ccodegen-units=1",
                        "-o", out / ("lib%s.rlib" % name), sources / (name + ".rs")], cwd=base.ROOT, check=True)
        flags += ["--extern", "%s=%s" % (name, out / ("lib%s.rlib" % name))]
    subprocess.run([*base.BASE, *flags, "-Clto=thin", "-Ccodegen-units=4", "-Crelocation-model=pie", "-Csave-temps", "--crate-type=staticlib",
                    "--out-dir", out / "thread", sources / "thread.rs"], cwd=base.ROOT, check=True)


CONTROLS = (
    ("another interval", "thread", "from_secs(60)", "from_secs(61)", "watch", "watch_thread"),
    ("path locked during the check", "thread", "let path = path.lock().clone();", "let path = path.lock();", "watch", "watch_thread"),
    ("tolerance read after a failed count", "base", "let Ok(_) = file_n_lines(path) else { return };", "let _ = file_n_lines(path);", "watch", "check_lines"),
    ("tolerance not trimmed", "base", "let _ = text.trim();", "drop(text);", "watch", "check_lines"),
    ("text trimmed at the end only", "base", "Ok(text.trim().to_owned())", "Ok(text.trim_end().to_owned())", "reader", "read_file_to_string"),
)


def controls(out, deps, target):
    made = []
    for label, name, old, new, variant, role in CONTROLS:
        folder = out / "control"
        shutil.rmtree(folder, ignore_errors=True)
        shutil.copytree(PROBE, folder / "probe")
        path = folder / "probe" / (name + ".rs")
        text = path.read_text()
        require(text.count(old) == 1, label)
        path.write_text(text.replace(old, new))
        rustc(folder / "out", variant, deps, folder / "probe")
        token, start = VARIANTS[variant][role]
        every = list(prior.functions(prior.load(folder / "out")))
        sizes = sorted({len(u[2]) for u in every if token in u[1]})
        native = target.body(start)
        require(sizes and not any(prior.qualifies(u[2], native, u[3]) for u in every), label)
        made.append(dict(control=label, start=hex(start), native_bytes=len(native), body_bytes=sizes))
        print("rejected", made[-1])
    return made


def audit(out, deps, write):
    target = prior.Target()
    print("node #115", sha(target.data))
    plt, glob, found = prior.imports(target), base.globs(target), base.callers(target)
    blob, records = bytearray(), []
    for variant, roles in VARIANTS.items():
        rustc(out / variant, variant, deps)
        objects = prior.load(out / variant)
        every = list(prior.functions(objects))
        for role, (token, start) in roles.items():
            native = target.body(start)
            hits = {u[2]: u for u in every if token in u[1] and prior.qualifies(u[2], native, u[3])}
            require(len(hits) == 1, (role, hex(start), len(hits)))
            unit, = hits.values()
            body, relocs = unit[2], prior.rows(unit[3])
            result = prior.compare(body, native, relocs)
            links = prior.bind(target, plt, glob, objects, start, unit)
            at = len(blob)
            blob += body
            records.append(dict(role=role, variant=variant, symbol=prior.stable(unit[1]), start=start, end=start + len(native),
                                target_body_sha256=sha(native), source_offset=at, source_length=len(body), source_body_sha256=sha(body),
                                relocations=relocs, links=links, comparison=result,
                                direct_callers=[hex(c) for c in sorted(found.get(start, ()))]))
            print(role, hex(start), len(native), "%d/%d" % (result["equal_non_relocation_bytes"], result["non_relocation_bytes"]),
                  len(links), "bound", "callers", records[-1]["direct_callers"])
    print(len(records), "bodies", sum(r["end"] - r["start"] for r in records), "bytes")
    result = dict(target_sha256=sha(target.data), records=records, controls=controls(out, deps, target))
    for name, content in (("bodies.bin", bytes(blob)), ("compiled.json", (json.dumps(result, indent=1) + "\n").encode())):
        if write:
            (HERE / name).write_bytes(content)
        require((HERE / name).read_bytes() == content, name)
        print(name, sha(content))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    dest = args.out.resolve()
    configure()
    dependencies(dest / "deps")
    audit(dest, dest / "deps/release/deps", args.write)
