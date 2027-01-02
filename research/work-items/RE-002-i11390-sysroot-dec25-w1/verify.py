#!/usr/bin/env python3
"""RE-002 #11390: four core, alloc and std generics of node #115 rebuilt with rustc 1.95.0.

  verify.py --check       committed bodies against the target FDEs, every relocation resolved (default)
  verify.py --self-test   --check, one-bit corruption controls and direct-call destination checks
  verify.py --rebuild     two clean rustc 1.95.0 builds under an empty CARGO_HOME, both equal to the
                          committed outputs; callees that match too; build controls that must not match
  verify.py --write       rebuild and write bodies.bin and records.json

The target is parsed as data and never executed. Bodies stay unlinked: destinations are read from
#115 and checked, not placed.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import copy
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-005-node115-serialization-vec-writer-twins"))
import fde_packet as fp  # noqa: E402

TPOFF32 = 23
FREE = {r"^_rjem_sdallocx$": 0x635de30}
CLEANUP = {r"16panic_in_cleanup$": 0x1680cab, r"^_Unwind_Resume$": fp.UNWIND_RESUME}
THREAD = {**CLEANUP, r"13drop_in_place\w+7Decoded": 0x562ed30, r"13drop_in_place\w+6ResultuI": 0x56266a0, r"20___rust_panic_cleanup$": 0x5bb19f0,
          r"5Write9write_fmt": 0x57d0b70, r"13drop_in_placeNt\w+5error5Error": 0x5631740, r"7process5abort$": 0x5c9b050}
DROP = r"4Drop4drop"
INLINE = "-Cllvm-args=-inline-threshold=400"
# source file, codegen units, extra rustc flags
ITER, CHAIN, PACKET = ("into_iter", 4, ()), ("chain", 3, (INLINE,)), ("packet", 3, ())
WINDOWS = [
    dict(va=0x59d0c90, unit=ITER, symbol=r"8IntoIter\w+5Block\w+" + DROP, callees={
        **FREE, **CLEANUP, r"13drop_in_place\w+5Block": 0x59539a0, r"13drop_in_place\w+6Parent": 0x5953e40}),
    dict(va=0x2b7ee50, unit=CHAIN, symbol=r"5Chain\w+8Iterator4fold", callees={
        **FREE, **CLEANUP, r"13drop_in_placeS\w+3Row": 0x2776f90, r"^_RNvX\w+8IntoIter\w+3Row\w+4Drop4drop": 0x2826700}),
    dict(va=0x565bfc0, unit=PACKET, symbol=r"6Packet\w+7Decoded\w+" + DROP, callees=THREAD),
    dict(va=0x565c0c0, unit=PACKET, symbol=r"6Packet\w+10Infallible\w+" + DROP, callees={
        **FREE, **{k: v for k, v in THREAD.items() if "Decoded" not in k}}),
]
# Callees of the windows that match as well. They are registered elsewhere, so they are compared but not registered.
ALSO = [dict(va=0x59539a0, unit=ITER, symbol=r"13drop_in_placeNt\w+5block5Block"),
        dict(va=0x2776f90, unit=CHAIN, symbol=r"13drop_in_placeS\w+3Row"),
        dict(va=0x57d0b70, unit=PACKET, symbol=r"^_RNvYNtNtNt\w+6Stderr\w+5Write9write_fmtC\w+3app$"),
        dict(va=0x5631740, unit=PACKET, symbol=r"13drop_in_placeNt\w+5error5ErrorEC\w+3app")]
CONTROLS = [("3 codegen units", ("into_iter", 3, ()), (0x59d0c90,)),
            ("default inline threshold", ("chain", 3, ()), (0x2b7ee50,)),
            ("4 codegen units", ("packet", 4, ()), (0x565bfc0, 0x565c0c0))]
BITS = [(0, 0), (0x0d, 3), (0x20, 1), (0x48, 5), (0x70, 7), (0x90, 2), (0xc0, 4), (0xe0, 6)]


def rustc(tmp, *args):
    r = subprocess.run(["rustc", "+1.95.0", *fp.FLAGS, *map(str, args)], cwd=tmp, capture_output=True, text=True)
    fp.check(r.returncode == 0, "rustc failed: " + r.stderr[-1500:])


def build(unit):
    source, units, extra = unit
    with tempfile.TemporaryDirectory() as tmp:
        rustc(tmp, "--crate-type=rlib", "--crate-name=jem_shim", HERE / "harness/jem_shim.rs")
        # The allocator entry points stay undefined; the linked file is discarded.
        rustc(tmp, "--crate-type=bin", "--crate-name=app", "-Clto=thin", f"-Ccodegen-units={units}", "-Csave-temps",
              "-Clink-arg=-Wl,--unresolved-symbols=ignore-all", "--extern", f"jem_shim={tmp}/libjem_shim.rlib",
              *extra, HERE / f"harness/{source}.rs")
        out = []
        for path in sorted(Path(tmp).glob("app.*.rcgu.o")):
            data = path.read_bytes()
            if data[:4] == b"\x7fELF":
                obj = fp.Obj(data)
                # Calls to local functions use section symbols; with one function per section, give them its name.
                owner = {s[2]: s[0] for s in obj.syms if s[1] == 2 and s[4]}
                obj.syms = [(owner.get(s[2], ""), *s[1:]) if s[1] == 3 else s for s in obj.syms]
                out += obj.functions()
        return out


def compile_all(units):
    with ThreadPoolExecutor(6) as ex:
        return list(ex.map(build, units))


def chosen(built):
    return lambda w: fp.pick(built[w["unit"]], w)


def fitting(t, built):
    """Drop glue has one copy per codegen unit; take the one that is as long as the target FDE."""
    return lambda w: fp.pick([f for f in built[w["unit"]] if len(f[1]) == t.ends[w["va"]] - w["va"]], w)


def resolve(t, w, rel, target):
    """fde_packet.resolve plus the two thread-local fields of std's LOCAL_PANIC_COUNT."""
    out = plain_resolve(t, w, [r for r in rel if r["kind"] != TPOFF32], target)
    tls = [(r, struct.unpack_from("<i", target, r["offset"])[0]) for r in rel if r["kind"] == TPOFF32]
    if len({r["offset"] for r, _ in tls}) != len(tls):
        raise ValueError('duplicate thread-local field offset')
    for r, value in tls:
        fp.check("17LOCAL_PANIC_COUNT" in r["symbol"], "thread-local symbol")
        fp.check(value - r["addend"] == tls[0][1] - tls[0][0]["addend"], "thread-local fields share one base")
        fp.check(value - r["addend"] == -0x460, "LOCAL_PANIC_COUNT offset")
        out.append(dict(offset=r["offset"], tls_offset=value))
    return sorted(out, key=lambda x: x["offset"])


plain_resolve, fp.resolve = fp.resolve, resolve


def document(recs, blob):
    total = dict(windows=len(recs), bytes=len(blob), relocations=sum(len(r["relocations"]) for r in recs))
    units = {f"{w['va']:#x}": dict(source=f"harness/{w['unit'][0]}.rs", codegen_units=w["unit"][1],
                                   extra_flags=list(w["unit"][2])) for w in WINDOWS}
    return dict(target=dict(path=fp.TARGET, sha256=fp.SHA256), rustc="1.95.0 (59807616e 2026-04-14)",
                flags=[*fp.FLAGS, "-Clto=thin"], builds=units, records=recs, total=total)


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
    fp.check(stable(document(recs, out)) == stable(old) and out == blob, "records differ")
    for r in recs:
        print(f"OK {r['start']:#x} {r['bytes']} B, {r['non_relocation_bytes']} non-relocation bytes equal, "
              f"{r['raw_equal_bytes']} raw-equal, {len(r['relocations'])} relocations")
        for d in r["destinations"]:
            print("   ", " ".join(f"{k}={v}" for k, v in d.items()))
    print("CHECK OK:", json.dumps(old["total"]))
    return old, blob


def stable(doc):
    """fde_packet.stable; the random .llvm suffix may also be on the compiled symbol itself."""
    doc = fp.stable(doc)
    return dict(doc, records=[dict(r, compiled_symbol=r["compiled_symbol"].split(".llvm.")[0]) for r in doc["records"]])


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
    units = [ITER, CHAIN, PACKET]
    with tempfile.TemporaryDirectory() as home:
        os.environ["CARGO_HOME"] = home
        built = compile_all(units * 2 + [c[1] for c in CONTROLS])
        fp.check(not any(Path(home).iterdir()), "CARGO_HOME stayed empty")
    pair = [dict(zip(units, built[:3])), dict(zip(units, built[3:6]))]
    outs = [fp.records(t, WINDOWS, chosen(b)) for b in pair]
    fp.check(outs[0][1] == outs[1][1], "two builds differ")
    if write:
        (HERE / "records.json").write_text(json.dumps(document(*outs[0]), indent=1) + "\n")
        (HERE / "bodies.bin").write_bytes(outs[0][1])
    old = json.loads((HERE / "records.json").read_text())
    for recs, blob in outs:
        fp.check(stable(document(recs, blob)) == stable(old), "rebuild differs from the committed records")
        fp.check(blob == (HERE / "bodies.bin").read_bytes(), "rebuild differs from bodies.bin")
    for r in fp.records(t, ALSO, fitting(t, pair[0]))[0]:
        print(f"ALSO EQUAL {r['start']:#x} {r['bytes']} B, {len(r['relocations'])} relocations (not registered here)")
    for (label, unit, vas), funcs in zip(CONTROLS, built[6:]):
        for w in WINDOWS:
            if w["va"] in vas:
                rejected(lambda: fp.records(t, [w], lambda x: fp.pick(funcs, x)), f"build control ({label}) {w['va']:#x}")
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
