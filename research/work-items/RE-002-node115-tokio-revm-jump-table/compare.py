"""RE-002 #3929. Verify a complete REVM JumpTable formatter and adjacent helper controls on node #115."""
import argparse
import json
from pathlib import Path
import struct

from build import HERE, SOURCES, vt


if not __debug__:
    raise RuntimeError("Run without -O")

UID = "node115-tokio-revm-jump-table-5bde720"
TARGET = {"fmt": 0x5bde720, "inner": 0x5bde940, "ssse3": 0x5bdeac0}
MARKERS = {
    "fmt": "JumpTable$u20$as$u20$core..fmt..Debug",
    "inner": "12encode_inner",
    "ssse3": "12encode_ssse3",
    "arc": "9drop_slow",
}
LENGTHS = {"fmt": 242, "inner": 372, "ssse3": 319}


def classify(name):
    return next((role for role, marker in MARKERS.items() if marker in name), None)


def group(directory, cgu):
    result = {}
    for item, code in vt.objects(sorted(directory.glob(f"cgu{cgu}.mod*.o")), classify):
        k = item["family"]
        assert k not in result
        result[k] = item, code
    return result


def field(text, start, offset):
    return start + offset + 4 + struct.unpack_from("<i", text, offset)[0]


def witness(elf, entries):
    bodies = {key: elf.body(u) for key, u in entries.items()}
    def dest(role, p):
        return field(bodies[role], entries[role], p)
    observed = {}
    for key, words in (("fmt", {0x17: b"JumpTable", 0x48: b"map", 0x83: b" }", 0x8a: b"}"}),
                       ("inner", {0xab: b"0123456789abcdef", 0x10d: b"0123456789abcdef"}),
                       ("ssse3", {0x15: bytes([15])*16, 0x1d: b"0123456789abcdef",
                                  0xae: b"0123456789abcdef", 0x126: b"0123456789abcdef"})):
        items = []
        for p, word in words.items():
            address = dest(key, p)
            assert elf.read(elf.ro, address, len(word)) == word
            items.append(dict(offset=p, address=address, data=word.hex()))
        observed[key] = items
    assert dest("fmt", 0x17)+9 == dest("fmt", 0x48)
    assert dest("fmt", 0xc2) == dest("fmt", 0xe6) == dest("inner", 0x168)
    assert dest("fmt", 0xee) == dest("inner", 0x170)
    assert dest("inner", 0x18) == dest("inner", 0x152)
    assert dest("inner", 0x42) == dest("inner", 0x5c)
    for role, off, child in (("fmt", 0x41, "inner"), ("inner", 0x90, "ssse3")):
        assert bodies[role][off-1] == 0xe8 and dest(role, off) == entries[child]
    table = dest("fmt", 0x4f)
    assert struct.unpack("<QQ", elf.read(elf.dr, table+8, 16)) == (24, 8)
    refs = []
    for delta, size in ((0, 21), (24, 20)):
        address = elf.rel[table+delta]
        code = elf.body(address)
        assert len(code) == size
        refs.append(dict(address=address, size=size, sha256=vt.digest(code)))
    return dict(data=observed, table=table, width=24, alignment=8, references=refs)


def evaluate(args):
    inputs = {}
    controls = {}
    for tag, directory in (("wave3", args.target_dir), ("wave2", args.control_dir)):
        inputs[tag] = json.loads((directory/"inputs.json").read_bytes())
        runs = {}
        for units in (1, 4, 2):
            chosen = group(directory, units)
            lengths = {k: len(text) for k, (_, text) in chosen.items()}
            print(tag, units, "Debug", lengths["fmt"], "encode_inner", lengths.get("inner"),
                  "Arc", lengths["arc"])
            runs[str(units)] = {k: dict(size=len(text), body_sha256=vt.digest(text))
                                for k, (_, text) in chosen.items()}
            assert lengths["arc"] == (261 if units == 4 else 256)
            if tag == "wave2":
                assert lengths["fmt"] == (357 if units == 1 else 353)
                if units == 2:
                    assert lengths["inner"] == 156
            elif units == 1:
                assert lengths["fmt"] == 567
            else:
                assert all(lengths[role] == n for role, n in LENGTHS.items())
                if units == 2:
                    candidate = chosen
        controls[tag] = runs
    for role in LENGTHS:
        assert controls["wave3"]["2"][role] == controls["wave3"]["4"][role]

    target = vt.Image(Path("artifacts/node/115/hl-node"), vt.TARGET)
    exe = vt.Image(args.target_dir/"legacy")
    local_entries = {}
    for role in TARGET:
        label = candidate[role][0]["symbol"]
        entry, = [u for u, names in exe.names.items()
                  if any(n == label or n.startswith(label+".llvm.") for n in names)]
        local_entries[role] = entry
    native = witness(target, TARGET)
    linked = witness(exe, local_entries)
    drop, debug = linked["references"]
    assert any("drop_in_place$LT$alloc..string..String" in n for n in exe.names[drop["address"]])
    assert any(("6String" in n and "5Debug3fmt" in n) or "string..String$u20$as$u20$core..fmt..Debug" in n
               for n in exe.names[debug["address"]])
    print("Checked JumpTable, map, String vtable and lower-case encoding data in both files")
    assert target.frames[0x5bde820]-0x5bde820 == 273
    records, methods, comparisons = [], {}, {}
    for role, start in TARGET.items():
        method, code = candidate[role]
        relocations = vt.bare(method["relocations"])
        raw = target.body(start)
        actual = exe.body(local_entries[role])
        equal = vt.compare(code, raw, relocations)
        placed = vt.compare(actual, raw, relocations)
        occupied = {i for r in relocations for i in range(r["offset"], r["offset"]+4)}
        assert all(code[i] == actual[i] for i in range(len(code)) if i not in occupied)
        assert len(raw) == LENGTHS[role]
        assert equal["relocation_qualified"] and not equal["raw_equal"]
        assert placed["relocation_qualified"] and not placed["raw_equal"]
        vt.negative_controls(code, raw, relocations)
        print(role, hex(start), "compiler", equal["raw_equal_bytes"], "linked", placed["raw_equal_bytes"],
              "of", len(raw), "literals", equal["equal_non_relocation_bytes"], "fields", len(relocations))
        record = dict(role=role, start=start, end=target.frames[start], source_body_sha256=vt.digest(code),
                      target_body_sha256=vt.digest(raw), relocations=relocations, comparison=equal)
        methods[role] = dict(compiler=method, linked_start=local_entries[role],
                             linked_sha256=vt.digest(actual), comparison=placed)
        if role == "fmt":
            record.update(id=UID, source_offset=0)
            records.append(record)
            primary = code
        else:
            comparisons[role] = record
    assert records[0]["comparison"]["raw_equal_bytes"] == 210
    assert len(records[0]["relocations"]) == 10
    print("Rejected 833 literal mutations and 25 field omissions in the three compiler bodies")
    print("One unplaced candidate. No helper or exact credit")
    proof = dict(target_sha256=target.sha, records=records, helpers=comparisons, controls=controls,
                 archive_sha256=SOURCES, observations=native)
    metadata = dict(inputs=inputs, local_executable_sha256=exe.sha, methods=methods, observations=linked)
    return {"records.json": proof, "local.json": metadata, "body.bin": primary}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir", type=Path, required=True)
    parser.add_argument("--control-dir", type=Path, required=True)
    parser.add_argument("--strict-local", action="store_true")
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, value in evaluate(args).items():
        if not isinstance(value, bytes):
            value = (json.dumps(value, sort_keys=True, separators=(",", ":"))+"\n").encode()
        if args.output_dir:
            args.output_dir.mkdir(parents=True, exist_ok=True)
            (args.output_dir/name).write_bytes(value)
        elif name == "local.json":
            original = vt.get(HERE/name, "a7a6fcc8cbed3ff06eea7fff1456f1a9bd779519397f805190fac22466983fa3")
            if args.strict_local:
                assert original == value
        else:
            assert (HERE/name).read_bytes() == value
        print(name, vt.digest(value))


if __name__ == "__main__":
    main()
