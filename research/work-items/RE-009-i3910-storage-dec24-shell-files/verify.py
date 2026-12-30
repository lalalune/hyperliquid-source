"""RE-009 #3910: base::fu and base::shell helpers 0x15024a0, 0x15028f0, 0x1505a50 and 0x1535fd0 of node #115.

  verify.py --check       committed bodies against the target FDEs, every relocation resolved (default)
  verify.py --self-test   --check, one-bit corruption controls and direct-call destination checks
  verify.py --rebuild     two clean rustc 1.95.0 builds, each under its own empty CARGO_HOME, both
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
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / "RE-005-node115-serialization-vec-writer-twins"))
import fde_packet as fp  # noqa: E402

VENDOR = [("anyhow", "2018", ROOT / "src/node115-base/vendor/anyhow-1.0.86/src/lib.rs", ["std_backtrace"]),
          ("shlex", "2015", ROOT / "src/node115-db/vendor/shlex-1.3.0/src/lib.rs", [])]
FREE = {r"^_rjem_sdallocx$": 0x635de30}
ENSURE = {r"2fu6is_dir$": 0x1500a60, r"10DirBuilder7__create": 0x5c8f4c0, r"10Components7as_path": 0x5c8e8c0,
          r"9from_utf8$": 0x16815e0, r"NCNv\w+2fu11ensure_dirs0": 0x1500b90}
WINDOWS = [
    dict(va=0x15024a0, symbol=r"2fu19write_bytes_to_file$", callees={
        **FREE, **ENSURE, r"4word4word$": 0x1501360, r"6format12format_inner": 0x141e3a0, r"2fu8tmp_path$": 0x1502f90,
        r"2fs5write5inner": 0x5ca5110, r"NCNv\w+2fu19write_bytes_to_file0": 0x15026e0, r"2fu2mv$": 0x1502da0}),
    dict(va=0x15028f0, symbol=r"2fu21copy_dir_with_options$", callees={
        **FREE, **ENSURE, r"4join": 0x15b0450, r"5Shell10wait_inner$": 0x1535fd0, r"6format12format_inner": 0x141e3a0}),
    dict(va=0x1505a50, symbol=r"2fu5touch$", callees={
        **ENSURE, r"2fu7is_file$": 0x1500d20, r"2fu19write_bytes_to_file$": 0x15024a0}),
    dict(va=0x1535fd0, symbol=r"5Shell10wait_inner$", callees={
        **FREE, r"4word4word$": 0x1501360, r"6format12format_inner": 0x141e3a0, r"2fu8tmp_path$": 0x1502f90,
        r"2fu11ensure_dirs$": 0x15020f0, r"15is_contained_in": 0x1531e30, r"^_rjem_malloc$": 0x6355830,
        r"18handle_alloc_error": 0x141e251, r"NCNv\w+10wait_inner0": 0x1536620, r"NCNv\w+10wait_inners_0": 0x15366a0,
        r"10format_err": 0x153dd10, r"16panic_in_cleanup": 0x1680cab}),
]
# Matched on the way; their windows belong to other packets, so they are compared but not registered here.
ALSO = [dict(va=0x15020f0, symbol=r"2fu11ensure_dirs$"), dict(va=0x1502f90, symbol=r"2fu8tmp_path$")]
CONTROLS = [("parent.unwrap_or(path)", ["neg_unwrap_or"], (0x15024a0, 0x15028f0, 0x1505a50)),
            ("empty slice literal", ["neg_empty_slice"], (0x1505a50,)),
            ("inline Shell::new", ["neg_inline_new"], (0x15028f0,)),
            ("Shell::run without caller location", ["neg_untracked_run"], (0x1505a50,)),
            ("status tested without a binding", ["neg_inline_ok"], (0x1535fd0,))]
BITS = [(0, 0), (0x0d, 3), (0x20, 1), (0x48, 5), (0x70, 7), (0x90, 2), (0xc0, 4), (0xf0, 6)]


def _strict_object_pairs_211_2004(pairs):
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
    return obj


def rustc(tmp, edition, *args):
    cmd = ["rustc", "+1.95.0", f"--edition={edition}", *fp.FLAGS[1:], *map(str, args)]
    r = subprocess.run(cmd, cwd=tmp, capture_output=True, text=True)
    fp.check(r.returncode == 0, "rustc failed: " + r.stderr[-1500:])


def build(cfg):
    cfg = [x for c in cfg for x in ("--cfg", c)]
    with tempfile.TemporaryDirectory() as tmp:
        tmp, rlib = Path(tmp), ["--crate-type=rlib"]
        for name, edition, src, extra in VENDOR:
            rustc(tmp, edition, *rlib, "--crate-name", name, *(x for c in extra for x in ("--cfg", c)),
                  "--cfg", 'feature="std"', "--cfg", 'feature="default"', src)
        rustc(tmp, "2021", *rlib, "--crate-name=jem_shim", HERE / "harness/jem_shim.rs")
        ext = ["-L", tmp, *(x for n in ("anyhow", "shlex") for x in ("--extern", f"{n}={tmp}/lib{n}.rlib"))]
        rustc(tmp, "2021", *rlib, "--crate-name=base", "-Ccodegen-units=256", *cfg, *ext, HERE / "harness/base/lib.rs")
        # The allocator entry points stay undefined; the linked file is discarded.
        rustc(tmp, "2021", "--crate-type=bin", "--crate-name=app", "-Clto=thin", "-Ccodegen-units=256", "-Csave-temps",
              "-Clink-arg=-Wl,--unresolved-symbols=ignore-all", *ext, "--extern", f"base={tmp}/libbase.rlib",
              "--extern", f"jem_shim={tmp}/libjem_shim.rlib", HERE / "harness/main.rs")
        objs = [o.read_bytes() for o in sorted(tmp.glob("*.o"))]
        return [f for o in objs if o[:4] == b"\x7fELF" for f in named(fp.Obj(o)).functions()
                if "4base2fu" in f[0] or "4base5shell" in f[0]]


def chosen(funcs):
    return lambda w: fp.pick(funcs, w)


def document(recs, blob):
    total = dict(windows=len(recs), bytes=len(blob), relocations=sum(len(r["relocations"]) for r in recs))
    return dict(target=dict(path=fp.TARGET, sha256=fp.SHA256), rustc="1.95.0 (59807616e 2026-04-14)",
                flags=[*fp.FLAGS, "-Clto=thin", "-Ccodegen-units=256"], records=recs, total=total)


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
    # rustc is called directly; an empty CARGO_HOME shows no registry crate can be involved.
    with tempfile.TemporaryDirectory() as home:
        os.environ["CARGO_HOME"] = home
        with ThreadPoolExecutor(4) as ex:
            built = list(ex.map(build, [[], []] + [c[1] for c in CONTROLS]))
        fp.check(not any(Path(home).iterdir()), "CARGO_HOME stayed empty")
    outs = [fp.records(t, WINDOWS, chosen(f)) for f in built[:2]]
    fp.check(outs[0][1] == outs[1][1], "two builds differ")
    doc = document(*outs[0])
    if write:
        (HERE / "records.json").write_text(json.dumps(doc, indent=1) + "\n")
        (HERE / "bodies.bin").write_bytes(outs[0][1])
    old = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_211_2004)
    for recs, blob in outs:
        fp.check(fp.stable(document(recs, blob)) == fp.stable(old), "rebuild differs from the committed records")
        fp.check(blob == (HERE / "bodies.bin").read_bytes(), "rebuild differs from bodies.bin")
    for r in fp.records(t, ALSO, chosen(built[0]))[0]:
        print(f"ALSO EQUAL {r['start']:#x} {r['bytes']} B, {len(r['relocations'])} relocations (not registered here)")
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
