"""RE-008 #3926. Independently compile and place both #115 history providers."""
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.with_name("RE-008-node115-consensus-signing-bindings")))
from verify import Object, Target, SHA, ROOT, compare, check, sha

SOURCE = ROOT / "src/node115-consensus/src/proposer/history.rs"
PATH = "node/src/consensus/validator_set.rs"
BUILD = ["rustc", "+1.95.0", "--crate-type=rlib", "--edition=2024",
         "--target=x86_64-unknown-linux-gnu", "-Csymbol-mangling-version=v0",
         "-Copt-level=3", "-Coverflow-checks=yes", "-Ccodegen-units=1",
         "-Crelocation-model=pie", "--emit=obj", "-o", "provider.o", PATH]
# ELF VAs. The providers have a common diagnostic but different window and
# BTreeMap range monomorphizations, with 7 and 3 words per value respectively.
CASES = [
    (0x595e5c0, 586, 0x64e64b0, b"stakes", 0x9383ef, 7, 0x4dce480, 0x51f5620),
    (0x595c3a0, 595, 0x64e8738, b"jailed validators", 0x9383de, 3, 0x4dce7b0, 0x51f5470)]
INNER = b"\x09Querying \xc0\x25 for high round, is execution behind?\0"
OUTER = (b"\xc0\x16 @@ [committed_round: \xc0\x12] @ [final_until: "
         b"\xc0\x1b] @ [self.execution_round: \xc0\x01]\0")


def build(args):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        path = Path(tmp) / PATH
        path.parent.mkdir(parents=True)
        shutil.copyfile(SOURCE, path.with_name("history.rs"))
        lines = (HERE / "probe.rs").read_text(encoding="utf-8").splitlines()
        i, = [i for i, line in enumerate(lines) if "Location::caller()" in line]
        check(i < 164, "source coordinate")
        lines[i] = " " * 12 + lines[i].lstrip()
        lines[i:i] = [""] * (163 - i)
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        subprocess.run(args, cwd=tmp, check=True)
        return (Path(tmp) / "provider.o").read_bytes()


def location(target, obj, idx, va):
    file = PATH.encode()
    record = struct.pack("<QQII", 0, len(file), 164, 13)
    check(obj.body(idx) == target.read(".data.rel.ro", va, 24) == record, "Location")
    (offset, typ, add, _, literal, value), = obj.relocs(idx)
    check((offset, typ) == (0, 1) and target.relative[va] == 0x44bf91, "file pointer")
    check(file == target.read(".rodata", 0x44bf91, len(file)) ==
          obj.body(literal)[value+add:value+add+len(file)], "validator_set.rs")


def analyze(target, case, offset):
    start, size, slot, label, addr, words, through, prev = case
    cmd = BUILD + (["--cfg", "jailed"] if words == 3 else [])
    raw = build(cmd)
    check(raw == build(cmd), "two fresh objects")
    actual = target.body(start)
    check(len(actual) == size and target.relative[slot] == start, "provider slot and FDE")
    obj = Object(raw)
    symbol, section = obj.function("lookup", size)
    body = obj.body(section)
    edges = [(2, "label", addr), (2, "fmtRe", 0x5616320), (2, "inner", 0x43d23c),
             (2, "3Msg", 0x582a220), (2, "6Commit", 0x582a020), (2, "5Round", 0x582a120),
             (2, "outer", 0x430c2a), (2, "Location", 0x64b6898), (9, "log", 0x64e0b18),
             (4, "7through", through), (4, "11predecessor", prev)]
    literals = {"label": label, "inner": INNER, "outer": OUTER}
    predicted, fields, sites = bytearray(body), [], []
    for edge, rela in zip(edges, obj.relocs(section), strict=True):
        kind, role, dest = edge
        off, typ, add, sym, idx, value = rela
        check((kind, -4) == (typ, add) and body[off:off+4] == bytes(4), role)
        if kind == 9:
            check(not idx and sym == role and body[off-2:off] == b"\xff\x15", role)
            check(target.relative[dest] == 0x150b310 and 0x150b310 in target.ends, role)
        elif kind == 4:
            check(idx and role in sym and f"Ayj{words}_" in sym and value == 0, role)
            check(body[off-1] == 0xe8 and dest in target.ends, role)
        else:
            check(idx and body[off-3:off-1] == b"\x48\x8d", role)
            if role in literals:
                text = literals[role]
                check(obj.body(idx)[value:value+len(text)] == text ==
                      target.read(".rodata", dest, len(text)), role)
            elif role == "Location":
                check(value == 0, role)
                location(target, obj, idx, dest)
            else:
                check(role in sym and "Display" in sym and value == 0 and
                      obj.names[idx].startswith(".text.") and dest in target.ends, role)
        struct.pack_into("<i", predicted, off, dest+add-start-off)
        fields.append(dict(offset=off, width=4, type=kind, addend=add))
        sites.append(dict(role=role, symbol=sym, symbol_value=value, destination=dest))
    result = compare(body, actual, fields)
    check(result["relocation_qualified"] and predicted == actual, "fixed-layout prediction")
    masked = {i for f in fields for i in range(f["offset"], f["offset"]+4)}
    for pos in set(range(size)) - masked:
        changed = bytearray(body)
        changed[pos] ^= 1
        check(not compare(changed, actual, fields)["relocation_qualified"], "instruction control")
    for field in fields:
        changed = bytearray(predicted)
        changed[field["offset"]] ^= 1
        check(compare(body, changed, fields)["relocation_qualified"] and changed != actual,
              "wrong placement must fail full prediction")
    print(hex(start), result, len(body)-len(masked), "instruction controls,", len(fields), "edge controls")
    record = dict(name=f"Consensus {label.decode()} history ({start:#x})", start=start,
                  end=start+size, slot=slot, build=cmd, object_sha256=sha(raw),
                  bounds="Whole #115 FDE, provider slot, validator_set.rs Location and Rust section",
                  source_symbol=symbol, source_offset=offset, source_length=size,
                  source_body_sha256=sha(body), target_body_sha256=sha(actual),
                  prediction_sha256=sha(predicted), comparison=result, relocations=fields, sites=sites)
    return record, body


def main():
    (ROOT / "work").mkdir(exist_ok=True)
    target = Target()
    records, rebuilt = [], bytearray()
    for case in CASES:
        record, body = analyze(target, case, len(rebuilt))
        records.append(record)
        rebuilt.extend(body)
    result = dict(target_sha256=SHA, source_sha256=sha(SOURCE.read_bytes()), records=records)
    for name, data in (("records.json", json.dumps(result, indent=2)), ("rebuilt.hex", rebuilt.hex())):
        dest = HERE / name
        if sys.argv[1:] == ["--write"]:
            dest.write_text(data + "\n", encoding="utf-8")
        check(dest.read_bytes() == (data + "\n").encode(), name)
    print("PASS #115 validator history, four builds, both slots, warning templates and 22 edges")


if __name__ == "__main__":
    main()
