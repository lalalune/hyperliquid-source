"""RE-002 vendored-crates-p16, issue 11389. PerpUserState rmp Serialize, Vec<u8> writer: #115 0x4d70b50, 1869 bytes.

Default: check the committed rebuilt body and records against #115 (no compiler needed), then run corruption controls.
--rebuild: copy the committed RE-002-node115-outcome-spec-pretty harness, insert probe.rs before trackers::run and
probe_run.rs at its start, give PerpUserState.l the type chrono::NaiveDateTime (as RE-010-i3919-perp-user-state-serialize
does), build the bin target with rustc 1.95.0 at 8 codegen units and -C save-temps, select the
1869-byte PerpUserState::serialize bodies and require the committed body and records.
--write: rebuild and rewrite rebuilt.bin and records.json.

The relocation destinations are read from #115 itself (each field is decoded from the target); the check is that one symbol
never reaches two addresses inside one copy. The result line says whether the body is equal outside the relocation fields.
"""
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-008-node115-consensus-signing-bindings"))
from verify import Object, Target, SHA, ROOT, check, sha  # noqa: E402

HARNESS = HERE.parent / "RE-002-node115-outcome-spec-pretty" / "harness"
COPIES = [0x4d70b50]
SIZE = 1869
UNITS = 8
PATTERN = r"PerpUserState\$GT\$9serialize17h"
KINDS = (2, 4, 9, 41, 42)


def _strict_object_pairs_222_0134(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def command(units):
    return ["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked", "-p", "trading_state_encoders",
            "--bin", "trading_state_encoders_one", "--", f"-Ccodegen-units={units}"]


def harness(tmp):
    """The harness copy with the probe: relative Cargo paths made absolute, probe.rs and probe_run.rs inserted."""
    dst = Path(tmp, "harness")
    shutil.copytree(HARNESS, dst)
    for toml in [dst / "Cargo.toml"] + sorted(dst.glob("*/Cargo.toml")):
        t = toml.read_text()
        t = re.sub(r"\"(\.\./)+src/", "\"" + str(ROOT) + "/src/", t)
        t = re.sub(r"\"(\.\./)+RE-", "\"" + str(HERE.parent) + "/RE-", t)
        toml.write_text(t)
    tr = dst / "l" / "src" / "trackers.rs"
    anchor = "pub fn run() " + chr(123) + "\n"
    s = tr.read_text()
    check(s.count(anchor) == 1, "one trackers::run")
    tr.write_text(s.replace(anchor, (HERE / "probe.rs").read_text() + anchor + (HERE / "probe_run.rs").read_text()))
    book = dst / "l" / "src" / "book.rs"
    old = "pub l: Option<Time>,"
    s = book.read_text()
    check(s.count(old) == 1, "one PerpUserState.l")
    book.write_text(s.replace(old, "pub l: chrono::NaiveDateTime,"))
    return dst


def build(units=UNITS):
    """The 1869-byte PerpUserState::serialize bodies and their RELA rows, from the save-temps objects of the harness bin."""
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        env = dict(os.environ)
        env["CARGO_TARGET_DIR"] = str(Path(tmp, "target"))
        env["RUSTFLAGS"] = "-C save-temps"
        subprocess.run(command(units), check=True, cwd=harness(tmp), env=env, capture_output=True)
        found = []
        for f in sorted(Path(tmp, "target", "release", "deps").glob("trading_state_encoders_one-*.trading_state_encoders_one.*.rcgu.o")):
            obj = Object(f.read_bytes())
            for name, kind, index, value, n in obj.syms:
                if kind == 2 and index and value == 0 and n == SIZE and re.search(PATTERN, name):
                    found.append((obj.body(index)[:n], [r[:4] for r in obj.relocs(index)]))
        check(len(found) >= 1, ("1869-byte PerpUserState::serialize instances", len(found)))
        check(all(f[0] == found[0][0] for f in found), "all instances have the same bytes")
        check(all([r[:3] for r in f[1]] == [r[:3] for r in found[0][1]] for f in found), "all instances have the same relocation sites")
        return found[0][0], [tuple(r) for r in found[0][1]]


def compare(target, start, body, rows):
    actual = target.body(start)
    check(len(actual) == SIZE and len(body) == SIZE, "whole FDE, same length")
    fields, seen = [], dict()
    for off, typ, add, symbol in rows:
        check(typ in KINDS and add == -4 and body[off:off+4] == bytes(4), ("RELA", off))
        rel, = struct.unpack_from("<i", actual, off)
        got = start+off+4+rel
        key = (symbol, typ)
        check(seen.setdefault(key, got) == got, ("one symbol, two destinations", symbol))
        fields.append(dict(offset=off, type=typ, addend=add, width=4, symbol=symbol, target_destination=hex(got),
                           opcode_equal=body[off-2:off] == actual[off-2:off]))
    masked = set(i for f in fields for i in range(f["offset"], f["offset"]+4))
    differ = [i for i in range(SIZE) if i not in masked and body[i] != actual[i]]
    runs = []
    for i in differ:
        if runs and runs[-1][1] == i:
            runs[-1][1] = i+1
        else:
            runs.append([i, i+1])
    return dict(bytes=SIZE, relocation_field_bytes=len(masked), raw_equal_bytes=SIZE-len(masked)-len(differ),
                differing_bytes=len(differ), differing_runs=[[hex(a), b-a] for a, b in runs], relocations=len(fields),
                equal_outside_relocations=not differ), fields, actual


def records(target, body, rows):
    out = dict(target_sha256=SHA, harness="research/work-items/RE-002-node115-outcome-spec-pretty/harness with probe.rs and probe_run.rs",
               build=" ".join(command(UNITS)) + " (RUSTFLAGS=-C save-temps)", records=[])
    for start in COPIES:
        comparison, fields, actual = compare(target, start, body, rows)
        out["records"].append(dict(start=start, end=start+SIZE, source_offset=0, source_body_sha256=sha(body),
                                   target_body_sha256=sha(actual), comparison=comparison, relocations=fields))
    return out


def controls(target, start, body, rows):
    """A one-byte change outside the relocation fields must move the differing count by one step; inside them it is ignored."""
    base = compare(target, start, body, rows)[0]
    masked = set(r[0]+k for r in rows for k in range(4))
    n, actual = 0, target.body(start)
    for pos in range(SIZE):
        if pos in masked:
            continue
        changed = bytearray(body)
        changed[pos] ^= 0x40
        c = compare(target, start, bytes(changed), rows)[0]
        step = 1 if body[pos] == actual[pos] else (-1 if changed[pos] == actual[pos] else 0)
        check(c["differing_bytes"] == base["differing_bytes"]+step, ("control", pos))
        n += 1
    return n


def main(argv):
    target = Target()
    doc = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_222_0134) if (HERE / "records.json").exists() else None
    if "--rebuild" in argv or "--write" in argv:
        body, rows = build()
        rec = records(target, body, rows)
        if "--write" in argv:
            (HERE / "rebuilt.bin").write_bytes(body)
            (HERE / "records.json").write_text(json.dumps(rec, indent=1)+"\n")
            doc = rec
        check((HERE / "rebuilt.bin").read_bytes() == body and doc == rec, "committed body and records")
        print(f"rebuild: {UNITS} codegen units, instances with one body, {sha(body)}")
    body = (HERE / "rebuilt.bin").read_bytes()
    for r in doc["records"]:
        rows = [(f["offset"], f["type"], f["addend"], f["symbol"]) for f in r["relocations"]]
        check(sha(body) == r["source_body_sha256"], "rebuilt.bin digest")
        comparison, _, actual = compare(target, r["start"], body, rows)
        check(comparison == r["comparison"] and sha(actual) == r["target_body_sha256"], "comparison")
        n = controls(target, r["start"], body, rows)
        c = comparison
        print(f"0x{r["start"]:x} PerpUserState::serialize: {c["bytes"]} bytes, {c["raw_equal_bytes"]} raw-equal, "
              f"{c["relocation_field_bytes"]} relocation-field bytes, {c["differing_bytes"]} bytes differ outside relocation "
              f"fields at {c["differing_runs"]}; {n} corruption controls passed")
        print("RESULT unmatched same-extent candidate" if not c["equal_outside_relocations"] else "RESULT equal outside relocations")


if __name__ == "__main__":
    main(sys.argv[1:])
