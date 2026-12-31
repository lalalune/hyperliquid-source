"""RE-009 #3910: the node #115 storage snapshot conversion 0x22b6070 (421 B).

  verify.py --check       committed body against the target FDE, every relocation resolved (default)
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
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-005-node115-serialization-vec-writer-twins"))
import fde_packet as fp  # noqa: E402

CONV = dict(prog="conv.rs", units=3, va=0x22b6070, symbol=r"^_RINvNt\w+3app7convert4convNt\w+1RE", callees={
    r"8IntoIter.*8Iterator4fold": 0x2702d20,
    r"8IntoIter.*4Drop4drop": 0x2829d50,
    r"21do_reserve_and_handle": 0x231e050,
    r"drop_in_placeINt.*3Vec": 0x22fd4f0,
    r"12handle_error": 0x141e264,
    r"16panic_in_cleanup": 0x1680cab,
})
SOURCE_CONTROLS = [("no unit fillers", dict(CONV, cfg=["neg_nofill"])),
                   ("callers in another unit", dict(CONV, cfg=["neg_far_caller"])),
                   ("six codegen units", dict(CONV, units=6))]
BITS = [(0, 0), (13, 3), (0x29, 1), (0x60, 5), (0xc0, 7), (0x120, 2), (0x160, 4), (0x18b, 6)]

def _strict_object_pairs_222_0134(pairs):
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


def build(w):
    cfg = [x for c in w.get("cfg", []) for x in ("--cfg", c)]
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        ext = []
        for name, src in (("jem_shim", "jem_shim.rs"), ("size_model", "lib.rs")):
            fp.rustc("--crate-type=rlib", f"--crate-name={name}", "-Cembed-bitcode=yes",
                     "-o", tmp / f"lib{name}.rlib", HERE / "harness" / src, cwd=tmp)
            ext += ["--extern", f"{name}={tmp}/lib{name}.rlib"]
        fp.rustc("--crate-type=bin", "--crate-name=app", "-Clto=thin", f"-Ccodegen-units={w['units']}",
                 "-Csave-temps", *cfg, *ext, "--out-dir", tmp, HERE / "harness" / w["prog"], cwd=tmp)
        return [f for o in sorted(tmp.glob("app.*.rcgu.o")) for f in named(fp.Obj(o.read_bytes())).functions()]


def document(recs, blob):
    total = dict(windows=len(recs), bytes=len(blob), relocations=sum(len(r["relocations"]) for r in recs))
    return dict(target=dict(path=fp.TARGET, sha256=fp.SHA256), rustc="1.95.0 (59807616e 2026-04-14)",
                flags=fp.FLAGS, records=recs, total=total)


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
    recs, out = fp.records(t, [CONV], committed(blob, old["records"]))
    fp.check(fp.stable(document(recs, out)) == fp.stable(old) and out == blob, "records differ")
    r = recs[0]
    print(f"OK {r['start']:#x} {r['bytes']} B, {r['non_relocation_bytes']} non-relocation bytes equal, "
          f"{r['raw_equal_bytes']} raw-equal, {len(r['relocations'])} relocations")
    for d in r["destinations"]:
        print("   ", " ".join(f"{k}={v}" for k, v in d.items()))
    print("CHECK OK:", json.dumps(old["total"]))
    return old, blob


def self_test(t):
    old, blob = check(t)
    r = old["records"][0]
    fields = {o for x in r["relocations"] for o in range(x["offset"], x["offset"] + x["width"])}
    for off, bit in BITS:
        fp.check(off not in fields, f"control offset {off:#x} is a relocation field")
        bad = bytearray(blob)
        bad[off] ^= 1 << bit
        rejected(lambda: fp.records(t, [CONV], committed(bytes(bad), old["records"])), f"bit {bit} at +{off:#x}")
    bad = copy.deepcopy(old["records"])
    bad[0]["relocations"][0]["offset"] += 1
    rejected(lambda: fp.records(t, [CONV], committed(blob, bad)), "relocation shifted by one byte")
    va, size = CONV["va"], r["bytes"]
    body, n = t.at(va, size), 0
    for x in r["relocations"]:
        if x["kind"] in (fp.PC32, fp.PLT32) and body[x["offset"] - 1] in (0xE8, 0xE9):
            dest = va + x["offset"] + 4 + struct.unpack_from("<i", body, x["offset"])[0]
            fp.check(dest in t.ends or dest == fp.UNWIND_RESUME, f"E8/E9 destination {dest:#x} is not an FDE start")
            n += 1
    fp.check(n > 0, "no direct calls checked")
    fp.check(va + size == t.ends[va], "exact .eh_frame extent")
    print(f"SELF-TEST OK: {len(BITS)} bit controls, {n} E8/E9 destinations at FDE starts")


def clean_build(w):
    return fp.pick(build(w), w)


def rebuild(t, write=False):
    # rustc is called directly; an empty CARGO_HOME shows no registry crate can be involved.
    with tempfile.TemporaryDirectory() as home:
        os.environ["CARGO_HOME"] = home
        jobs = [CONV, CONV] + [w for _, w in SOURCE_CONTROLS]
        with ThreadPoolExecutor(5) as ex:
            built = list(ex.map(clean_build, jobs))
        fp.check(not any(Path(home).iterdir()), "CARGO_HOME stayed empty")
    outs = [fp.records(t, [CONV], lambda w, f=f: f) for f in built[:2]]
    fp.check(outs[0][1] == outs[1][1], "two builds differ")
    doc = document(*outs[0])
    if write:
        (HERE / "records.json").write_text(json.dumps(doc, indent=1) + "\n")
        (HERE / "bodies.bin").write_bytes(outs[0][1])
    old = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_222_0134)
    for recs, blob in outs:
        fp.check(fp.stable(document(recs, blob)) == fp.stable(old), "rebuild differs from the committed records")
        fp.check(blob == (HERE / "bodies.bin").read_bytes(), "rebuild differs from bodies.bin")
    for (label, w), f in zip(SOURCE_CONTROLS, built[2:]):
        rejected(lambda: fp.records(t, [w], lambda _: f), f"source control ({label}, {len(f[1])} B)")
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
