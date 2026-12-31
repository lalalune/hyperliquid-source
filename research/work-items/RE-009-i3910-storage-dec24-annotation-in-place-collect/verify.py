#!/usr/bin/env python3
"""Rebuild #115 0x3d5ccf0 (alloc from_iter_in_place of the HIP-3 annotation keyword collect).

  verify.py               check the committed body and records against the target (default)
  verify.py --self-test   check, then reject one-bit changes and a shifted relocation
  verify.py --rebuild     two clean rustc 1.95.0 builds, each under its own empty CARGO_HOME, both
                          equal to the committed records; the source controls must not match
  verify.py --write       rebuild and write records.json and bodies.bin

The target is parsed as data and never executed. rustc is called directly and only std is used,
so an empty CARGO_HOME shows that no registry crate is involved.
"""
import argparse
import copy
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-005-node115-serialization-vec-writer-twins"))
import fde_packet as fp  # noqa: E402

KEYWORDS = r"5checkKja_"  # instance for the 10-byte keyword limit
WINDOWS = [dict(va=0x3d5ccf0, symbol=r"18from_iter_in_place\w*" + KEYWORDS, callees={
    r"8try_fold\w*" + KEYWORDS: 0x3d3ae00, r"IntoIter\w*4Drop4drop": 0x3d57ac0, r"_Unwind_Resume": fp.UNWIND_RESUME})]
ALSO = [dict(va=0x3d3ae00, symbol=r"8try_fold\w*" + KEYWORDS),  # built in the same run, registered elsewhere
        dict(va=0x3d5c180, symbol=r"11try_process\w*" + KEYWORDS)]
CONTROLS = [("no company collects", ["no_company"], 4), ("16 codegen units", [], 16)]
BITS = [(0, 0), (0x0d, 3), (0x20, 1), (0x48, 5), (0x70, 7), (0x90, 2), (0xc0, 4), (0x180, 6)]


def _strict_object_pairs_223_0204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def rustc(tmp, *args):
    cmd = ["rustc", "+1.95.0", *fp.FLAGS, *map(str, args)]
    r = subprocess.run(cmd, cwd=tmp, capture_output=True, text=True)
    fp.check(r.returncode == 0, "rustc failed: " + r.stderr[-1500:])


def build(arg):
    cfg, units = arg
    cfg = [x for c in cfg for x in ("--cfg", c)]
    with tempfile.TemporaryDirectory() as tmp:
        tmp, ext = Path(tmp), ["-L", tmp]
        for name, n in (("jem_shim", 16), ("names", units)):
            rustc(tmp, "--crate-type=rlib", f"--crate-name={name}", f"-Ccodegen-units={n}", *cfg, *ext,
                  HERE / f"harness/{name}.rs")
            ext += ["--extern", f"{name}={tmp}/lib{name}.rlib"]
        rustc(tmp, "--crate-type=bin", "--crate-name=app", "-Clto=thin", "-Csave-temps",
              "-Clink-arg=-Wl,--unresolved-symbols=ignore-all", *ext, HERE / "harness/main.rs")  # never run
        objs = [o.read_bytes() for o in sorted(tmp.glob("app.names*.o"))]
        return [f for o in objs if o[:4] == b"\x7fELF" for f in fp.Obj(o).functions()]


def chosen(funcs):
    return lambda w: fp.pick(funcs, w)


def document(recs, blob):
    total = dict(windows=len(recs), bytes=len(blob), relocations=sum(len(r["relocations"]) for r in recs))
    return dict(target=dict(path=fp.TARGET, sha256=fp.SHA256), rustc="1.95.0 (59807616e 2026-04-14)",
                flags=[*fp.FLAGS, "-Clto=thin", "names: -Ccodegen-units=4"], records=recs, total=total)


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


def line(r):
    start, n, q, raw, k = r["start"], r["bytes"], r["non_relocation_bytes"], r["raw_equal_bytes"], len(r["relocations"])
    return f"{start:#x} {n} B, {q} non-relocation bytes equal, {raw} raw-equal, {k} relocations"


def check(t):
    old, blob = json.loads((HERE / "records.json").read_text()), (HERE / "bodies.bin").read_bytes()
    recs, out = fp.records(t, WINDOWS, committed(blob, old["records"]))
    fp.check(fp.stable(document(recs, out)) == fp.stable(old) and out == blob, "records differ")
    for r in recs:
        print("OK", line(r))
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
    with tempfile.TemporaryDirectory() as home:
        os.environ["CARGO_HOME"] = home
        with ThreadPoolExecutor(2) as ex:
            built = list(ex.map(build, [([], 4), ([], 4)] + [(c[1], c[2]) for c in CONTROLS]))
        fp.check(not any(Path(home).iterdir()), "CARGO_HOME stayed empty")
    outs = [fp.records(t, WINDOWS, chosen(f)) for f in built[:2]]
    fp.check(outs[0][1] == outs[1][1], "two builds differ")
    if write:
        (HERE / "records.json").write_text(json.dumps(document(*outs[0]), indent=1) + "\n")
        (HERE / "bodies.bin").write_bytes(outs[0][1])
    old = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_223_0204)
    for recs, blob in outs:
        fp.check(fp.stable(document(recs, blob)) == fp.stable(old), "rebuild differs from the committed records")
        fp.check(blob == (HERE / "bodies.bin").read_bytes(), "rebuild differs from bodies.bin")
    for w in ALSO:
        recs, _ = fp.records(t, [w], chosen(built[0]))
        print("ALSO", line(recs[0]), "(already registered elsewhere, not counted here)")
    for (label, _, _), funcs in zip(CONTROLS, built[2:]):
        for w in WINDOWS:
            va = w["va"]
            rejected(lambda: fp.records(t, [w], chosen(funcs)), f"source control ({label}) {va:#x}")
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
