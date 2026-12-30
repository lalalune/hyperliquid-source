"""RE-008 #3915. Rebuild the 304-byte consensus block clone at 0x2e32e60 and compare it with the whole #115 FDE.

Default: check the committed rebuilt body and records against #115 (no compiler needed).
--rebuild: compile source/ with rustc 1.95.0, check that the body and records are the committed ones,
and run the codegen-unit control. --write: rebuild and rewrite rebuilt.bin and records.json.
"""
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-008-node115-consensus-signing-bindings"))
from verify import Object, Target, SHA, ROOT, check, sha

START, SIZE = 0x2e32e60, 1133
PATTERN = r"node\.\.Block\$u20\$as\$u20\$core\.\.clone\.\.Clone\$GT\$5clone17h"
PC32, PLT32, GOTPCREL = 2, 4, 9
ROLES = [
    ("_rjem_malloc", 0x64df480), ("memcpy", 0x64df508), ("_rjem_sdallocx", 0x64df4a0),
    ("raw_vec12handle_error", 0x64df498), ("6option13unwrap_failed", 0x64df830), ("panic_in_cleanup", 0x64df4c0),
    ("clone_subtree", 0x2467470), ("vec_deque..VecDeque", 0x24ed2b0),
    ("rules..Tc$u20$as$u20$core..clone..Clone$GT$5clone", 0x2e30150),
    ("drop_in_place$LT$rules..Tc$GT$", 0x2df8f70), ("_Unwind_Resume", 0x63f0a50), ("anon.", 0x64304c0),
]
"""Symbol fragment of each relocation in the rebuilt body, and the #115 address it must reach (GOT slots by slot)."""


def _strict_object_pairs_215_2204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def rustc():
    sysroot = subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()
    commit = re.search(r"commit-hash: (\S+)", subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True))[1]
    return ["rustc", "+1.95.0", f"--remap-path-prefix={sysroot}/lib/rustlib/src/rust=/rustc/{commit}",
            "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes", "-Clto=thin"]


def commands(units):
    r = rustc()
    return [r+["-Ccodegen-units=1", "--crate-type=rlib", "--crate-name=rules", "--out-dir=out", "rules.rs"],
            r+["--crate-type=bin", "--crate-name=node", "-Csave-temps", f"-Ccodegen-units={units}",
               "--extern=rules=out/librules.rlib", "-Clink-arg=-Wl,--unresolved-symbols=ignore-all",
               "--out-dir=out", "node.rs"]]


def build(units=1):
    """The derived clone of Block, its body and its RELA rows, from the save-temps objects."""
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        tmp = Path(tmp)
        for source in (HERE / "source").iterdir():
            shutil.copy(source, tmp)
        for args in commands(units):
            subprocess.run(args, check=True, cwd=tmp, capture_output=True)
        found = []
        for f in sorted((tmp / "out").glob("*.rcgu.o")):
            obj = Object(f.read_bytes())
            for name, kind, index, value, n in obj.syms:
                if kind == 2 and index and value == 0 and re.search(PATTERN, name):
                    found.append((name, obj.body(index)[:n], [r[:4] for r in obj.relocs(index)]))
        check(len(found) == 1, ("one Block::clone", len(found)))
        return found[0]


def role(symbol):
    hits = [dest for token, dest in ROLES if token in symbol]
    check(len(hits) == 1, ("role", symbol))
    return hits[0]


def compare(target, body, rows):
    actual = target.body(START)
    check(len(actual) == SIZE and len(body) == SIZE, "whole FDE, same length")
    fields, resolved = [], 0
    for off, typ, add, symbol in rows:
        check(typ in (PC32, PLT32, GOTPCREL) and add == -4 and body[off:off+4] == bytes(4), ("RELA", off))
        want = role(symbol)
        rel, = struct.unpack_from("<i", actual, off)
        got = START+off+4+rel
        ok = body[off-2:off] == actual[off-2:off] and got == want
        resolved += ok
        fields.append(dict(offset=off, type=typ, addend=add, width=4, symbol=re.sub("17h[0-9a-f]{16}E$", "", symbol),
                           expected_destination=hex(want), target_destination=hex(got), resolved=ok))
    masked = {i for f in fields for i in range(f["offset"], f["offset"]+4)}
    differ = [i for i in range(SIZE) if i not in masked and body[i] != actual[i]]
    runs = []
    for i in differ:
        if runs and runs[-1][1] == i:
            runs[-1][1] = i+1
        else:
            runs.append([i, i+1])
    return dict(bytes=SIZE, relocation_field_bytes=len(masked), raw_equal_bytes=SIZE-len(masked)-len(differ),
                differing_bytes=len(differ), differing_runs=[[hex(a), b-a] for a, b in runs],
                relocations=len(fields), relocations_resolved=resolved,
                equal_outside_relocations=not differ), fields, actual


def records(target, symbol, body, rows):
    comparison, fields, actual = compare(target, body, rows)
    return dict(target_sha256=SHA, symbol=re.sub("17h[0-9a-f]{16}E$", "", symbol), start=START, end=START+SIZE,
                source_sha256={p.name: sha(p.read_bytes()) for p in sorted((HERE / "source").iterdir())},
                builds=[" ".join(c[c.index("--edition=2021"):]) for c in commands(1)],
                target_body_sha256=sha(actual), comparison=comparison,
                records=[dict(start=START, end=START+SIZE, source_offset=0, source_body_sha256=sha(body),
                              relocations=fields)])


def controls(target, body, rows):
    """A one-byte change outside the relocation fields must change the count; inside them it is ignored."""
    base = compare(target, body, rows)[0]
    masked = {r[0]+k for r in rows for k in range(4)}
    n, actual = 0, target.body(START)
    for pos in range(SIZE):
        if pos in masked:
            continue
        changed = bytearray(body)
        changed[pos] ^= 0x40
        c = compare(target, bytes(changed), rows)[0]
        step = 1 if body[pos] == actual[pos] else (-1 if changed[pos] == actual[pos] else 0)
        check(c["differing_bytes"] == base["differing_bytes"]+step, ("control", pos))
        n += 1
    return n


def main(argv):
    target = Target()
    doc = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_215_2204) if (HERE / "records.json").exists() else None
    if "--rebuild" in argv or "--write" in argv:
        symbol, body, rows = build(1)
        again = build(1)
        check(again == (symbol, body, rows), "two fresh builds")
        rec = records(target, symbol, body, rows)
        _, wide, _ = build(16)
        rec["control"] = dict(codegen_units=16, bytes=len(wide),
                              note="sixteen node units keep a Vec capacity check that #115 does not have")
        check(len(wide) != SIZE, "codegen-unit control")
        if "--write" in argv:
            (HERE / "rebuilt.bin").write_bytes(body)
            (HERE / "records.json").write_text(json.dumps(rec, indent=1)+"\n")
            doc = rec
        check((HERE / "rebuilt.bin").read_bytes() == body and doc == rec, "committed body and records")
        print(f"rebuild: same body twice, {sha(body)}; control: 16 node codegen units give {len(wide)} bytes")
    body = (HERE / "rebuilt.bin").read_bytes()
    rows = [(f["offset"], f["type"], f["addend"], f["symbol"]+"17h0000000000000000E") for f in doc["records"][0]["relocations"]]
    check(sha(body) == doc["records"][0]["source_body_sha256"], "rebuilt.bin digest")
    comparison, _, actual = compare(target, body, rows)
    check(comparison == doc["comparison"] and sha(actual) == doc["target_body_sha256"], "comparison")
    n = controls(target, body, rows)
    c = comparison
    c_bytes = c["bytes"]
    c_raw_equal_bytes = c["raw_equal_bytes"]
    c_differing_bytes = c["differing_bytes"]
    c_relocations_resolved = c["relocations_resolved"]
    c_relocations = c["relocations"]
    c_differing_runs = c["differing_runs"]
    print(f"0x{START:x} consensus Block clone: {c_bytes} bytes, {c_raw_equal_bytes} raw-equal, "
          f"{c_differing_bytes} bytes differ outside relocation fields in {len(c_differing_runs)} runs, "
          f"{c_relocations_resolved}/{c_relocations} relocations reach the expected #115 destination")
    print(f"{n} corruption controls passed")
    print("RESULT unmatched same-extent candidate" if not c["equal_outside_relocations"] else "RESULT equal outside relocations")


if __name__ == "__main__":
    main(sys.argv[1:])
