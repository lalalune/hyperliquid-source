"""Offline Rust 1.95.0 probes for the four #3927 error paths."""
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
ROOT = ITEMS.parents[1]
BRIDGE = ITEMS/"RE-011-i3917-bridge-typed-slots"
W = runpy.run_path(str(ITEMS/"RE-012-i3927-thread-closure-tables/witness.py"))
B = runpy.run_path(str(BRIDGE/"verify.py"))
from unwind_compare_115 import Object, require

PATTERNS = {
    "wallet": "wa/t/*/release/deps/node_runtime_dec25_wave5-*.rcgu.o",
    "server": "server/release/deps/infoweb-*.rcgu.o",
    "replica": "rep/stream-cgus/probe.*.rcgu.o",
    "formatter": "rep/error-cgus/format.format.*.rcgu.o",
    "command": "command/target/*/release/deps/libbridge_error.so.objs/bridge_error.bridge_error*.o",
}
# Caller, extent, PC32 fields, Debug table, size, alignment, drop, fmt
CASES = {
    "wallet": (0x2A45950, 3628, [2910, 2973], 0x6443E38, 8, 8, 0x29EC070, 0x1457040),
    "server": (0x2AE1360, 801, [608], 0x6447428, 8, 8, 0x2AAF970, 0x2E723F0),
    "replica": (0x4E09AB0, 335, [236], 0x649CC58, 24, 8, 0x4DF4C50, 0x4E00BF0),
    "command": (0x5654BF0, 4460, [4137], 0x64AAE40, 112, 16, 0x5630000, 0x46EF6D0),
}


def run(*args, **env):
    subprocess.run(args, check=True, cwd=ROOT, env=dict(os.environ, CARGO_NET_OFFLINE="true",
                   CARGO_BUILD_JOBS="3", CARGO_INCREMENTAL="0", **env))


def build(folder):
    runpy.run_path(str(ITEMS/"RE-012-i3927-node-runtime-dec25-wave5/verify.py"))["build"](
        folder/"wa", (16, ""))
    crate = folder/"ss"
    shutil.copytree(ITEMS/"RE-012-node115-info-server-serve-poll/harness", crate)
    shutil.copy(HERE/"server.lock", crate/"Cargo.lock")
    memchr = ROOT/"src/global-constants/vendor/memchr-2.8.2"
    with (crate/"Cargo.toml").open("a") as f:
        f.write(f'\n[patch.crates-io]\nmemchr={{path="{memchr}"}}\n')
    run("cargo", "+1.95.0", "build", "--offline", "--locked", "--release",
        "--manifest-path", crate/"Cargo.toml", "--target-dir", folder/"server",
        RUSTC_WRAPPER=str(ITEMS/"RE-001-node115-unit-sweep/units.sh"), SWEEP_UNITS="16")
    run("bash", ITEMS/"RE-012-node115-replica-serialization/build.sh",
        (folder/"rep").relative_to(ROOT), DEPS_DIR=str(folder/"server/release"))

    cli = folder/"command"
    cli.mkdir()
    for ext in ("toml", "lock"):
        shutil.copy(BRIDGE/f"error.{ext}", cli/f"Cargo.{ext}")
    runpy.run_path(str(BRIDGE/"stage.py"))["error"](cli)
    triple = "x86_64-unknown-linux-gnu"
    linker = ITEMS/"RE-011-i3917-bridge-plain-serde-json/link.sh"
    args = ["cargo", "+1.95.0", "--offline", "--locked",
            "--config", f'target.{triple}.jemalloc.rustc-link-lib=["jemalloc"]',
            "--config", f'target.{triple}.jemalloc.rustc-cfg=["prefixed"]',
            "rustc", "--manifest-path", cli/"Cargo.toml", "--target", triple, "--release",
            "--lib", "--", "-Csymbol-mangling-version=v0", f"-Clinker={linker}"]
    run(*args)
    baseline = extract(folder, "command")["methods"][0]
    # Give the io::Error destructor an address-taken use as a trait object slot.
    with (cli/"error.rs").open("a") as f:
        f.write("""
#[no_mangle]
pub fn debug_io(value: &std::io::Error) -> &dyn std::fmt::Debug {
    value
}
""")
    run(*args)
    return baseline


def functions(folder, role):
    for path in sorted(folder.glob(PATTERNS[role])):
        raw = path.read_bytes()
        if raw.startswith(b"\x7fELF"):
            obj = Object(raw)
            for fn in obj.functions():
                yield obj, fn


def normalize(name):
    name = re.sub(r"17h[0-9a-f]{16}E|\.llvm\.\d+|Cs[A-Za-z0-9]+_", "", name)
    return re.sub(r"anon\.[0-9a-f]{32}\.", "anon.", name)


def code(row):
    obj, fn = row
    rec = W["function"](obj, fn)
    rec["unwind"] = W["unwind"](obj.frame(fn[1], fn[2]))
    for field in rec["fields"]:
        field["symbol"] = normalize(field["symbol"])
    return dict(rec, name=normalize(rec["name"]))


def section(obj, fn, field):
    kind, sym, add = obj.relocations(fn[1])[fn[2]+field]
    _, idx, value = B["symbol"](obj, sym)
    require(kind == 2 and add == -4 and not value and obj.sh[idx][8] >= 8 and
            obj.section_name(idx).startswith(".data.rel.ro.") and len(obj.section(idx)) == 32,
            "expected Debug table")
    return idx


def extract(folder, role):
    rows = list(functions(folder, role))
    _, size, fields, *_ = CASES[role]
    if role == "command":
        size, fields = 11, [6]
    (obj, fn), = [(o, f) for o, f in rows if f[3] == size and
                  (role != "command" or "erased" in f[0]) and f[2]+fields[0] in o.relocations(f[1])]
    idx, = {section(obj, fn, field) for field in fields}
    methods = []
    for off, (kind, sym, add) in sorted(obj.relocations(idx).items()):
        name, sec, pos = B["symbol"](obj, sym)
        require(kind == 1 and not add, "unexpected method relocation")
        method, = [(o, f) for o, f in rows if (o is obj and f[1:3] == (sec, pos))
                   or (not sec and name in f[0])]
        if off == 0:
            drop = method
        methods.append(dict(offset=off, kind=kind, addend=add, **code(method)))
    rec = dict(body=obj.section(idx).hex(), parent=code((obj, fn)), methods=methods)
    if role == "command" and any("debug_io" in f[0] for _, f in rows):
        rec.update(cli_helpers(rows, drop))
    if role == "replica":
        method, = [(o, f) for o, f in functions(folder, "formatter") if methods[1]["name"] ==
                   normalize(f[0][0])]
        rec["isolated"] = code(method)
    return rec


def cli_helpers(rows, drop):
    obj, (_, idx, start, size) = drop
    require(not start and size == 842, "drop extent")
    refs = obj.relocations(idx)
    helpers = {}
    for key, offsets in [("io", [309, 390, 453]), ("nested", [498, 768])]:
        (kind, sym, add), = {refs[off] for off in offsets}
        _, sec, value = B["symbol"](obj, sym)
        require((kind, add, value) == (4, -4, 0), "drop call")
        helper, = [(o, f) for o, f in rows if o is obj and f[1:3] == (sec, 0)]
        helpers[key] = code(helper)
    (io_obj, io), = [(o, f) for o, f in rows if "debug_io" in f[0]]
    table = section(io_obj, io, 6)
    kind, sym, add = io_obj.relocations(table)[0]
    name, _, value = B["symbol"](io_obj, sym)
    require((kind, add, value) == (1, 0, 0) and
            normalize(name.removeprefix(".text.")) == helpers["io"]["name"], "io table drop")
    switches = []
    for field in (32, 83, 429, 367):
        kind, sym, add = refs[field]
        _, sec, value = B["symbol"](obj, sym)
        require(kind == 2 and obj.section_name(sec).startswith(".rodata."), "switch")
        switches.append((sec, value + add + 4, field))
    sec, = {s for s, _, _ in switches}
    require(obj.section(sec) == bytes(225*4), "switch section")
    cases = []
    for pos, (kind, sym, add) in sorted(obj.relocations(sec).items()):
        _, text, value = B["symbol"](obj, sym)
        origin = max(base for _, base, _ in switches if base <= pos)
        require(pos == 4*len(cases) and text == idx and kind == 2, "case field")
        cases.append(value + add - (pos - origin))
    return dict(helpers=helpers, switches=[[base, field] for _, base, field in switches], cases=cases)


def rebuild():
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        folder = Path(tmp)
        baseline = build(folder)
        return dict(baseline=baseline, **{role: extract(folder, role) for role in CASES})
