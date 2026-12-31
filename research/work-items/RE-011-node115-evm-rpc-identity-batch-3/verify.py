"""Recompile the shared #115 block read and check the complete poll and both tables."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SOURCE = ROOT / "src/evm-rpc/src/block_read.rs"
TARGET = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x2a0bf50, 0x2a0c2ce
CALLERS = [0x2a0b3fa, 0x2a0ba32, 0x2a0c37e, 0x2a0c9d6]

sys.path[:0] = [str(ROOT / "tools"), str(HERE.parent / "RE-002-node115-std-census")]
from byte_progress import compare, digest, require
from census import object_functions
from elf_index import sections
from fde_extents import eh_frame_records


def build(path):
    (path / "block_read.rs").write_bytes(SOURCE.read_bytes())
    (path / "harness.rs").write_bytes((HERE / "harness.rs").read_bytes())
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-O", "-C", "overflow-checks=yes",
                    "-C", "codegen-units=1", "--crate-name", "model", "-C", "lto=thin",
                    "-C", "save-temps", "harness.rs", "-o", "polls"], cwd=path, check=True)
    obj, = path.glob("polls.model*.rcgu.o")
    (names, code, reloc), = [
        f for f in object_functions(obj.read_bytes())
        if "block_read14read_by_number28_" in f[0][0] and "drop_in_place" not in f[0][0]]
    symbol, = names
    # Each table uses its own base. PC32 addends incorporate the entry offset.
    raw = subprocess.check_output(["objdump", "-r", "-j", ".rodata." + symbol, obj], text=True)
    tables = []
    for line in raw.splitlines():
        if "R_X86_64_" not in line:
            continue
        off, kind, value = line.split()
        name, addend = value.split("+")
        require(kind == "R_X86_64_PC32" and name == ".text." + symbol, "table reference")
        i = len(tables)
        require(int(off, 16) == 4 * i, "table position")
        tables.append(int(addend, 16) - 4 * (i if i < 4 else i - 4))
    return symbol, code, reloc, tables


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    data = TARGET.read_bytes()
    require(digest(data) == SHA, "wrong target")
    version = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    print(HERE.name, SHA, version)
    secs = {s["name"]: s for s in sections(data)}

    def read(section, va, length):
        sec = secs[section]
        delta = va - sec["address"]
        require(0 <= delta <= sec["size"] - length, f"{va:#x} outside {section}")
        pos = sec["offset"] + delta
        return data[pos:pos + length]

    fde, = [f for f in eh_frame_records(data)[1] if f["start"] == START]
    require(fde["end"] == END, "unwind extent")
    for va in CALLERS:
        op, delta = struct.unpack("<Bi", read(".text", va, 5))
        require(op == 0xe8 and va + 5 + delta == START, "caller")
    body = read(".text", START, END - START)
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        symbol, code, reloc, tables = build(Path(tmp))
    rels = [dict(offset=o, type=k, addend=a, width=4) for o, k, a in reloc]
    refs = [START + o + 4 + struct.unpack_from("<i", body, o)[0] for o, _, _ in reloc]
    require(refs[:2] == [0x6012a4, 0x6012b4] and reloc[:2] == [(33, 2, -4), (88, 2, 12)],
            "dispatch tables")
    require([v for v, (_, k, _) in zip(refs, reloc) if k == 4] ==
            [0x2a191e0, 0x29e6c90, 0x63f0a50, 0x29e6c90, 0x63f0a50], "call sequence")
    targets = []
    for base, count in zip(refs, [4, 6]):
        targets.extend(base + x - START for x in struct.unpack(
            f"<{count}i", read(".rodata", base, count * 4)))
    require(targets == [0x2e, 0x32d, 0x320, 0x12f, 0x67, 0x67, 0x67, 0x65, 0x315, 0xb6],
            "poll state or selector table")
    loc = 0x6444ff8
    rela = secs[".rela.dyn"]
    path, = [v for a, kind, v in struct.iter_unpack(
        "<QQq", data[rela["offset"]:rela["offset"] + rela["size"]]) if kind == 8 and a == loc]
    length, line, col = struct.unpack("<QII", read(".data.rel.ro", loc + 8, 16))
    file = read(".rodata", path, length).decode()
    require(refs.count(loc) == 2 and file == "evm_rpc/src/evm_store.rs" and line == 488, "location")

    def measure(candidate, masks, jumps):
        require(jumps == targets, "table mismatch")
        result = compare(candidate, body, masks)
        require(len(result["non_relocation_difference_offsets"]) == 65 and
                result["relocation_bytes"] == 76, "unexpected comparison")
        return result

    comparison = measure(code, rels, tables)
    print(hex(START), len(code), "raw equal", comparison["raw_equal_bytes"],
          "outside masks", comparison["equal_non_relocation_bytes"],
          "of", comparison["non_relocation_bytes"], "qualified", comparison["relocation_qualified"])
    for name, candidate, masks, jumps in [
            ("opcode", bytes([code[0] ^ 1]) + code[1:], rels, tables),
            ("short body", code[:-1], rels, tables),
            ("missing relocation", code, rels[1:], tables),
            ("pending routed to earliest", code, rels, tables[:8] + [tables[7]] + tables[9:])]:
        try:
            measure(candidate, masks, jumps)
        except ValueError:
            print("rejected", name)
        else:
            raise ValueError(f"control accepted: {name}")
    row = dict(name="read_by_number", symbol=symbol, start=START, end=END, fde=fde,
               callers=list(map(hex, CALLERS)), location=[hex(loc), file, line, col],
               state_offsets=tables[:4], selector_offsets=tables[4:], source_offset=0,
               source_body_sha256=digest(code), target_body_sha256=digest(body), relocations=rels,
               target_references=list(map(hex, refs)), comparison=comparison)
    inputs = [SOURCE, HERE / "harness.rs"]
    doc = dict(packet=HERE.name, component="evm-rpc", issue=3922, target_sha256=SHA,
               compiler=version, inputs={str(p.relative_to(ROOT)): digest(p.read_bytes())
                                         for p in inputs}, records=[row])
    for name, value in [("records.json", (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode()),
                        ("bodies.bin", code)]:
        if args.write:
            (HERE / name).write_bytes(value)
        else:
            require((HERE / name).read_bytes() == value, f"rebuild drift: {name}")


if __name__ == "__main__":
    main()
