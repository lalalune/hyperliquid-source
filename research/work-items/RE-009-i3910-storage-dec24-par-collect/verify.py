"""RE-009 #3910: the node #115 storage snapshot collectors 0x231e880, 0x231ef30 (779 B each) and 0x231eb90 (913 B).

  verify.py --check       committed bodies against the target FDEs, every relocation resolved (default)
  verify.py --self-test   --check, one-bit corruption controls and direct-call destination checks
  verify.py --rebuild     two clean offline cargo builds (rustc 1.95.0), each under its own empty CARGO_HOME,
                          both equal to the committed outputs; build controls that must not match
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
sys.path.insert(0, str(HERE.parent / "RE-005-node115-serialization-vec-writer-twins"))
import fde_packet as fp  # noqa: E402

UNITS, THRESHOLD = 2, 350
LOCATION = (0x642d728, "/library/core/src/iter/traits/accum.rs", 204, 1)
COMMON = {r"9call_once": 0x5bbd780, r"15global_registry": 0x5bbc210, r"do_reserve_and_handle": 0x231e050,
          r"24panic_const_add_overflow": 0x1681da0, r"16panic_in_cleanup": 0x1680cab,
          r"^_rjem_sdallocx$": 0x635de30}
ROWS = {**COMMON, r"LinkedList.*Drop\$GT\$4drop": 0x2e4bdc0, r"^_ZN4core3ptr\d+drop_in_place\$LT\$alloc\.\.vec\.\.Vec\$LT\$par_collect": 0x22fc5b0}
PAIRS = {**COMMON, r"LinkedList.*Drop\$GT\$4drop": 0x2e4bb60, r"^_ZN4core3ptr\d+drop_in_place\$LT\$alloc\.\.vec\.\.Vec\$LT\$\$LP\$": 0x2304910}
BRIDGE = r"24bridge_producer_consumer6helper"
WINDOWS = [dict(va=0x231e880, row="Vec$LT$par_collect..Row", callees={**ROWS, BRIDGE: 0x29fa060}),
           dict(va=0x231eb90, row="Vec$LT$$LP$$u5b$u8", callees={**PAIRS, BRIDGE: 0x29fc240}),
           dict(va=0x231ef30, row="Vec$LT$par_collect..Row", callees={**ROWS, BRIDGE: 0x29fb190})]
CONTROLS = [("no other LinkedList users", UNITS, THRESHOLD, ["neg_nolists"], (0x231e880, 0x231eb90)),
            ("eight codegen units", 8, THRESHOLD, [], (0x231e880, 0x231eb90)),
            ("default inline threshold", UNITS, None, [], (0x231e880,))]
BITS = [(0, 0), (0x11, 3), (0x90, 1), (0x150, 5), (0x1a8, 7), (0x230, 2), (0x2a0, 4), (0x305, 6)]


def _strict_object_pairs_225_0304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def build(units, threshold, cfg=()):
    """Unlinked ThinLTO objects of one offline cargo build in its own target directory and empty CARGO_HOME."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        (tmp / "home").mkdir()
        env = {k: v for k, v in os.environ.items() if k not in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS")}
        env.update(CARGO_HOME=str(tmp / "home"), CARGO_TARGET_DIR=str(tmp / "t"), CARGO_BUILD_JOBS="4",
                   CARGO_TERM_COLOR="never")
        extra = ["-Csave-temps", f"-Ccodegen-units={units}", *(x for c in cfg for x in ("--cfg", c))]
        if threshold:
            extra.append(f"-Cllvm-args=-inline-threshold={threshold}")
        r = subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked", "--lib", "-q", "--manifest-path",
                            str(HERE / "harness/Cargo.toml"), "--", *extra], env=env, capture_output=True, text=True)
        fp.check(r.returncode == 0, "cargo build failed: " + r.stderr[-1500:])
        fp.check(not (tmp / "home/registry").exists(), "no registry under the empty CARGO_HOME")
        out = []
        for o in sorted((tmp / "t/release/deps").glob("par_collect*.rcgu.o")):
            data = o.read_bytes()
            if data[:4] == b"\x7fELF":
                out += [f for f in named(fp.Obj(data)).functions() if "collect_extended" in f[0]]
        return out


def named(obj):
    """Calls to local functions use section symbols; with one function per section, give them its name."""
    owner = {s[2]: s[0] for s in obj.syms if s[1] == 2 and s[4]}
    obj.syms = [(owner.get(s[2], ""), *s[1:]) if s[1] == 3 else s for s in obj.syms]
    return obj


def plain_hash(s):
    """Crate hashes in symbol names depend on the checkout path; the bodies do not."""
    return re.sub(r"17h[0-9a-f]{16}E", "17hE", s)


def choose(funcs):
    def get(w):
        hits = [f for f in funcs if any(w["row"] in r["symbol"] for r in f[2])]
        fp.check(len(hits) == 1, f"{len(hits)} compiled collectors for {w['row']}")
        name, body, rel = hits[0]
        return plain_hash(name), body, [dict(r, symbol=plain_hash(r["symbol"])) for r in rel]
    return get


def location(t, recs):
    """The one data operand is the panic Location of the length sum; compare it field by field."""
    va, path, line, col = LOCATION
    for r in recs:
        data = [(x, d) for x, d in zip(r["relocations"], r["operand_data"]) if x["kind"] == fp.PC32]
        fp.check(len(data) == 1 and data[0][0]["addend"] == -4, "one data operand")
        raw = bytes.fromhex(data[0][1]["bytes"])
        field = r["start"] + data[0][0]["offset"]
        fp.check(field + 4 + struct.unpack("<i", t.at(field, 4))[0] == va, "Location address")
        n, ln, cl = struct.unpack_from("<QII", raw, 8)
        fp.check(raw[8:24] == t.at(va + 8, 16) and (ln, cl) == (line, col), "Location length, line and column")
        text = t.at(t.dyn[va][1], n).decode()
        fp.check(text.endswith(path), text)
    return f"{path}:{line}:{col}"


def document(recs, blob):
    total = dict(windows=len(recs), bytes=len(blob), relocations=sum(len(r["relocations"]) for r in recs))
    return dict(target=dict(path=fp.TARGET, sha256=fp.SHA256), rustc="1.95.0 (59807616e 2026-04-14)",
                flags=["opt-level=3", "lto=thin", "overflow-checks", f"codegen-units={UNITS}", f"inline-threshold={THRESHOLD}"],
                records=recs, total=total)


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
            print("   ", " ".join(f"{k}={v}" for k, v in d.items() if k != "unchecked_data"))
    print("LOCATION OK:", location(t, recs))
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
    swap = dict(WINDOWS[0], callees=WINDOWS[2]["callees"])
    rejected(lambda: fp.records(t, [swap], committed(blob, old["records"])), "bridge of the twin")
    print(f"SELF-TEST OK: {3 * len(BITS)} bit controls, {n} E8/E9 destinations at FDE starts")


def rebuild(t, write=False):
    lock = (HERE / "harness/Cargo.lock").read_text()
    fp.check("registry+" not in lock, "Cargo.lock names a registry crate")
    jobs = [(UNITS, THRESHOLD, [])] * 2 + [c[1:4] for c in CONTROLS]
    with ThreadPoolExecutor(3) as ex:
        built = list(ex.map(lambda a: build(*a), jobs))
    outs = [fp.records(t, WINDOWS, choose(f)) for f in built[:2]]
    fp.check(outs[0][1] == outs[1][1], "two builds differ")
    doc = document(*outs[0])
    if write:
        (HERE / "records.json").write_text(json.dumps(doc, indent=1) + "\n")
        (HERE / "bodies.bin").write_bytes(outs[0][1])
    old = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_225_0304)
    for recs, blob in outs:
        fp.check(fp.stable(document(recs, blob)) == fp.stable(old), "rebuild differs from the committed records")
        fp.check(blob == (HERE / "bodies.bin").read_bytes(), "rebuild differs from bodies.bin")
    for (label, _, _, _, vas), funcs in zip(CONTROLS, built[2:]):
        for w in WINDOWS:
            if w["va"] in vas:
                rejected(lambda: fp.records(t, [w], choose(funcs)), f"build control ({label}) {w['va']:#x}")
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
