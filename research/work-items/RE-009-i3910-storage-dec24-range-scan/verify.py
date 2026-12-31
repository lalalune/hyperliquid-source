"""RE-009 #3910: block table range scan 0x2698000 of node #115.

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

WINDOWS = [dict(va=0x2698000, symbol=r"^_RINvM\w*5Table\w*4scanNt\w*7archive3Row", callees={
    r"5Table\w*7row_key": 0x26990d0, r"5Table\w*10row_prefix": 0x2697f20, r"7archive10decode_row": 0x26985d0,
    r"16in_place_collect18from_iter_in_place": 0x231bc30, r"13drop_in_placeTyNt\w*7archive\w*3Row": 0x26b51d0,
    r"13drop_in_place\w*7rocksdb7RawIter": 0x26ac0f0, r"13drop_in_place\w*7rocksdb11ReadOptions": 0x2437f20,
    r"13drop_in_place\w*5alloc3vec3VecTyNt\w*7archive\w*3Row": 0x26a7a70, r"_Unwind_Resume": fp.UNWIND_RESUME})]
CONTROLS = [("key parsed directly instead of over 0..count", ["neg_direct_key"], (0x2698000,)),
            ("decode result turned into an Option with ok()", ["neg_value_ok"], (0x2698000,)),
            ("bounds checked through the reference, then read", ["neg_late_bounds"], (0x2698000,)),
            ("limit tested with > instead of >=", ["neg_limit"], (0x2698000,)),
            ("key read without the small helper", ["neg_no_key_helper"], (0x2698000,))]
BITS = [(0, 0), (0x0d, 3), (0x20, 1), (0x48, 5), (0x70, 7), (0x90, 2), (0xc0, 4), (0xf0, 6)]


def _strict_object_pairs_219_0004(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


class Obj(fp.Obj):
    def operand(self, code, sym, add):
        """In a mergeable constant section a field addresses one entry, not the rest of the section."""
        d, sec = super().operand(code, sym, add), sym[2]
        if d and not sym[4] and self.sh[sec][2] & 0x10 and self.sh[sec][9]:
            d["bytes"] = d["bytes"][:2 * self.sh[sec][9]]
        return d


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
        tmp, ext = Path(tmp), ["-L", tmp]
        for name in ("jem_shim", "table", "archive"):
            rustc(tmp, "2021", "--crate-type=rlib", f"--crate-name={name}", "-Ccodegen-units=16", *cfg, *ext,
                  HERE / f"harness/{name}.rs")
            ext += ["--extern", f"{name}={tmp}/lib{name}.rlib"]
        # The allocator entry points stay undefined; the linked file is discarded.
        rustc(tmp, "2021", "--crate-type=bin", "--crate-name=app", "-Clto=thin", "-Csave-temps",
              "-Clink-arg=-Wl,--unresolved-symbols=ignore-all", *ext, HERE / "harness/main.rs")
        objs = [o.read_bytes() for o in sorted(tmp.glob("*.o"))]
        return [f for o in objs if o[:4] == b"\x7fELF" for f in named(Obj(o)).functions() if "4scan" in f[0]]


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
    old = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_219_0004)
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
