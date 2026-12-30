"""RE-009 #3910: row writes 0x57c49f0 and 0x57c5120 of node #115.

  verify.py --check       committed bodies against the target FDEs, every relocation resolved (default)
  verify.py --self-test   --check, one-bit corruption controls and direct-call destination checks
  verify.py --rebuild     two clean rustc 1.95.0 builds, each with its own empty CARGO_HOME, both
                          equal to the committed outputs; source controls that must not match
  verify.py --write       rebuild and write bodies.bin and records.json

The target is parsed as data and never executed. Bodies stay unlinked: destinations are read from
#115 and checked, not placed.
"""
import argparse
import copy
import json
import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / "RE-005-node115-serialization-vec-writer-twins"))
import fde_packet as fp  # noqa: E402

CALLS = {r"^_RNvMNt\w*4unix4timeNt\w*8Timespec3now": 0x5c842e0,
         r"6ConcathE6concat": 0x5b3df10, r"5clock7utc_now$": 0x1629690,
         r"7raw_vec12handle_error$": 0x141e264, r"13drop_in_placeNtNtNt\w*5ErrorE": 0x57e1970,
         r"7rocksdb\w*3RawE5write": 0x58287c0, r"13drop_in_placeAINt\w*3VechEj2_": 0x57d8780,
         r"^rocksdb_writebatch_create$": 0x5d34a00, r"^rocksdb_writebatch_put$": 0x5d34a50,
         r"^rocksdb_writebatch_destroy$": 0x5d3a910}
WINDOWS = [dict(va=0x57c49f0, symbol=r"^put_height$", callees={
               **CALLS, r"14or_insert_with": 0x51ebd90, r"3row6record": 0x4e3c1e0, r"4uint10write_uint": 0x57d00b0}),
           dict(va=0x57c5120, symbol=r"^put_place$", callees={
               **CALLS, r"14or_insert_with": 0x51eb7f0, r"3row6record": 0x4e3ab60, r"5Place\w*9serialize": 0x5b57740})]
CONTROLS = [("empty value from unwrap_or_else after the join", ["neg_joined"], (0x57c49f0,)),
            ("empty value from unwrap_or_else in each branch", ["neg_split"], (0x57c5120,)),
            ("no max(0) before the saturating add", ["neg_plain_add"], (0x57c49f0, 0x57c5120)),
            ("loop continues when there is no row", ["neg_continue"], (0x57c49f0, 0x57c5120)),
            ("row vector from vec![]", ["neg_vec"], (0x57c49f0, 0x57c5120))]
BITS = [(0, 0), (0x25, 3), (0x90, 1), (0x148, 5), (0x270, 7), (0x390, 2), (0x4c0, 4), (0x6f0, 6)]


def _strict_object_pairs_216_2234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def named(obj):
    """Calls to local functions use section symbols; with one function per section, give them its name."""
    owner = {s[2]: s[0] for s in obj.syms if s[1] == 2 and s[4]}
    obj.syms = [(owner.get(s[2], ""), *s[1:]) if s[1] == 3 else s for s in obj.syms]
    # Crate hashes in v0 names, and the back references counted over them, depend on the checkout path for the
    # crates Cargo builds. The bodies do not.
    obj.syms = [(re.sub(r"(Cs|B)[0-9A-Za-z]*_(?=[\dA-Z]|$)", r"\1_", s[0]), *s[1:]) for s in obj.syms]
    return obj


def rustc(tmp, edition, *args):
    cmd = ["rustc", "+1.95.0", f"--edition={edition}", *fp.FLAGS[1:], *map(str, args)]
    r = subprocess.run(cmd, cwd=tmp, capture_output=True, text=True)
    fp.check(r.returncode == 0, "rustc failed: " + r.stderr[-1500:])


def serializer(tmp):
    """Vendored serde and rmp-serde, one offline cargo build under its own empty CARGO_HOME."""
    (tmp / "home").mkdir()
    env = {k: v for k, v in os.environ.items() if k not in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS")}
    env.update(CARGO_HOME=str(tmp / "home"), CARGO_TARGET_DIR=str(tmp / "t"), CARGO_BUILD_JOBS="8",
               RUSTFLAGS="-Csymbol-mangling-version=v0 -Awarnings")
    r = subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-q", "--manifest-path",
                        str(HERE / "harness/Cargo.toml")], env=env, capture_output=True, text=True)
    fp.check(r.returncode == 0, "cargo build failed: " + r.stderr[-1500:])
    fp.check(not (tmp / "home/registry").exists(), "no registry under the empty CARGO_HOME")
    return tmp / "t/release/deps"


def build(cfg, deps):
    cfg = [x for c in cfg for x in ("--cfg", c)]
    ext = ["-L", deps]
    for name in ("rmp_serde", "serde"):
        found = list(deps.glob(f"lib{name}-*.rlib"))
        fp.check(len(found) == 1, f"one {name} rlib")
        ext += ["--extern", f"{name}={found[0]}"]
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        for name in ("table", "row"):
            rustc(tmp, "2021", "--crate-type=rlib", f"--crate-name={name}", "-Clinker-plugin-lto",
                  "-Ccodegen-units=16", *cfg, *ext, HERE / f"harness/{name}/src/lib.rs")
            ext += ["--extern", f"{name}={tmp}/lib{name}.rlib"]
        # The allocator and RocksDB entry points stay undefined; the linked file is discarded.
        rustc(tmp, "2021", "--crate-type=bin", "--crate-name=app", "-Clto=thin", "-Csave-temps",
              "-Clink-arg=-Wl,--unresolved-symbols=ignore-all", "-L", tmp, *ext, HERE / "harness/app/main.rs")
        objs = [o.read_bytes() for o in sorted(tmp.glob("*.o"))]
        return [f for o in objs if o[:4] == b"\x7fELF" for f in named(fp.Obj(o)).functions() if f[0].startswith("put_")]


def chosen(funcs):
    return lambda w: fp.pick(funcs, w)


def document(recs, blob):
    total = dict(windows=len(recs), bytes=len(blob), relocations=sum(len(r["relocations"]) for r in recs))
    return dict(target=dict(path=fp.TARGET, sha256=fp.SHA256), rustc="1.95.0 (59807616e 2026-04-14)",
                flags=[*fp.FLAGS, "-Clto=thin"], records=recs, total=total)


def committed(blob, recs):
    def get(w):
        r = next(x for x in recs if x["start"] == w["va"])
        body = blob[r["source_offset"]:r["source_offset"] + r["source_length"]]
        return r["compiled_symbol"], body, [dict(x, data=d) for x, d in zip(r["relocations"], r["operand_data"])]
    return get


def rejected(call, what):
    try:
        call()
    except SystemExit as e:
        print(f"NEGATIVE {what} rejected: {str(e)[:110]}")
        return
    raise SystemExit(f"FAIL: {what} accepted")


def check(t):
    old, blob = json.loads((HERE / "records.json").read_text()), (HERE / "bodies.bin").read_bytes()
    recs, out = fp.records(t, WINDOWS, committed(blob, old["records"]))
    fp.check(fp.stable(document(recs, out)) == fp.stable(old) and out == blob, "records differ")
    for r in recs:
        print(f"OK {r['start']:#x} {r['bytes']} B, {r['non_relocation_bytes']} non-relocation bytes equal, "
              f"{r['raw_equal_bytes']} raw-equal, {len(r['relocations'])} relocations")
        for d in r["destinations"]:
            print("   ", " ".join(f"{k}={v}" for k, v in d.items()))
    print("CHECK OK:", json.dumps(old["total"]))
    return old, blob


def self_test(t):
    old, blob = check(t)
    n = 0
    for w, r in zip(WINDOWS, old["records"]):
        va, size = w["va"], r["bytes"]
        fields = {o for x in r["relocations"] for o in range(x["offset"], x["offset"] + x["width"])}
        for off, bit in BITS:
            while off in fields:
                off += 1
            bad = bytearray(blob)
            bad[r["source_offset"] + off] ^= 1 << bit
            rejected(lambda: fp.records(t, [w], committed(bytes(bad), old["records"])), f"{va:#x} bit {bit} at +{off:#x}")
        body = t.at(va, size)
        for x in r["relocations"]:
            if x["kind"] in (fp.PC32, fp.PLT32) and body[x["offset"] - 1] in (0xE8, 0xE9):
                dest = va + x["offset"] + 4 + struct.unpack_from("<i", body, x["offset"])[0]
                fp.check(dest in t.ends or dest == fp.UNWIND_RESUME, f"E8/E9 destination {dest:#x} is not an FDE start")
                n += 1
        fp.check(va + size == t.ends[va], "exact .eh_frame extent")
    bad = copy.deepcopy(old["records"])
    bad[0]["relocations"][0]["offset"] += 1
    rejected(lambda: fp.records(t, WINDOWS[:1], committed(blob, bad)), "relocation shifted by one byte")
    print(f"SELF-TEST OK: {len(WINDOWS) * len(BITS)} bit controls, {n} E8/E9 destinations at FDE starts")


def rebuild(t, write=False):
    # Two complete builds, serializer included; the source controls reuse the first serializer build.
    with tempfile.TemporaryDirectory() as one, tempfile.TemporaryDirectory() as two, ThreadPoolExecutor(6) as ex:
        deps = list(ex.map(serializer, (Path(one), Path(two))))
        built = list(ex.map(build, [[], []] + [c[1] for c in CONTROLS], [deps[0], deps[1]] + [deps[0]] * len(CONTROLS)))
    outs = [fp.records(t, WINDOWS, chosen(f)) for f in built[:2]]
    fp.check(outs[0][1] == outs[1][1], "two builds differ")
    doc = document(*outs[0])
    if write:
        (HERE / "records.json").write_text(json.dumps(doc, indent=1) + "\n")
        (HERE / "bodies.bin").write_bytes(outs[0][1])
    old = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_216_2234)
    for recs, blob in outs:
        fp.check(fp.stable(document(recs, blob)) == fp.stable(old), "rebuild differs from the committed records")
        fp.check(blob == (HERE / "bodies.bin").read_bytes(), "rebuild differs from bodies.bin")
    for (label, _, vas), funcs in zip(CONTROLS, built[2:]):
        for w in WINDOWS:
            if w["va"] in vas:
                rejected(lambda: fp.records(t, [w], chosen(funcs)), f"source control ({label}) {w['va']:#x}")
    print("REBUILD OK: two identical builds, 0 registry crates")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for f in ("--check", "--self-test", "--rebuild", "--write"):
        ap.add_argument(f, action="store_true")
    a, t = ap.parse_args(), fp.Target()
    if a.write:
        rebuild(t, write=True)
    if a.self_test:
        self_test(t)
    elif not a.rebuild and not a.write or a.check:
        check(t)
    if a.rebuild:
        rebuild(t)


if __name__ == "__main__":
    main()
