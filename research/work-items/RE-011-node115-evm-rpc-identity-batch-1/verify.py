"""Rebuild #3922's two #115 transaction polls offline. Never execute either ELF."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PRIOR = HERE.parent / "RE-011-i3922-async-rpc-polls"
SOURCE = ROOT / "src/evm-rpc/src/transaction.rs"
TARGET = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SPECS = [
    ("transaction_by_hash", 0x2a267a0, 0x2a26d3c, 0x64456c0, 568, 0x2698760,
     [0x64456c8, 0x6444f68, 0x6444f50]),
    ("transaction_by_block_hash", 0x2a29760, 0x2a29d22, 0x6445810, 584, 0x2698b20,
     [0x6445818, 0x6445040, 0x642dc48]),
]
sys.path[:0] = [str(ROOT / "tools"), str(HERE.parent / "RE-002-node115-std-census")]
from byte_progress import compare, digest, require
from census import object_functions
from elf_index import sections
from fde_extents import eh_frame_records


def build(path):
    # Reuse the MIT ABI models, omitting the previous entrypoint and allocator.
    main = (PRIOR / "harness/mybin/src/main.rs").read_text().split("fn main()")[0]
    main = main.replace("use tikv_jemallocator::Jemalloc;", "").replace(
        "#[global_allocator]\nstatic GLOBAL: Jemalloc = Jemalloc;", "")
    (path / "candidate.rs").write_text(main + (HERE / "harness.rs").read_text())
    (path / "transaction.rs").write_bytes(SOURCE.read_bytes())
    lib = PRIOR / "harness/mylib/src/lib.rs"
    flags = ["rustc", "+1.95.0", "--edition=2021", "-O", "-C", "overflow-checks=yes",
             "-C", "codegen-units=1"]
    subprocess.run(flags + ["--crate-name", "mylib", "--crate-type=rlib", lib],
                   cwd=path, check=True)
    subprocess.run(flags + ["--extern", "mylib=libmylib.rlib", "--crate-name", "mybin",
                            "-C", "lto=thin", "-C", "save-temps", "candidate.rs", "-o", "polls"],
                   cwd=path, check=True)
    obj, = path.glob("polls.mybin*.rcgu.o")
    return list(object_functions(obj.read_bytes()))


def measure(data, start, end, code, rels):
    require(len(code) == end - start, "poll extent mismatch")
    result = compare(code, data, rels)
    require(result["relocation_qualified"], "non-relocation difference")
    return result


def controls(body, start, end, code, rels):
    for name, candidate, masks in [
        ("opcode", bytes([code[0] ^ 1]) + code[1:], rels),
        ("short body", code[:-1], rels),
        ("missing relocation", code, rels[1:]),
    ]:
        try:
            measure(body, start, end, candidate, masks)
        except ValueError:
            print(hex(start), "rejected", name)
        else:
            raise ValueError(f"control accepted: {name}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="regenerate packet comparison files")
    args = parser.parse_args()
    data = TARGET.read_bytes()
    require(digest(data) == SHA, "wrong target")
    version = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    print(HERE.name, SHA, version)
    secs = {s["name"]: s for s in sections(data)}
    fdes = eh_frame_records(data)[1]
    rela = secs[".rela.dyn"]
    pointers = {a: v for a, kind, v in struct.iter_unpack(
        "<QQq", data[rela["offset"]:rela["offset"] + rela["size"]]) if kind == 8}

    def read(section, va, length):
        sec = secs[section]
        delta = va - sec["address"]
        require(0 <= delta <= sec["size"] - length, f"{va:#x} outside {section}")
        pos = sec["offset"] + delta
        return data[pos:pos + length]

    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        functions = build(Path(tmp))
    rows, bodies = [], bytearray()
    for name, start, end, slot, size, lookup, locs in SPECS:
        fde, = [f for f in fdes if f["start"] == start]
        require(fde["end"] == end and pointers[slot] == start, "FDE or vtable entry")
        layout = struct.unpack("<QQ", read(".data.rel.ro", slot - 16, 16))
        require(layout == (size, 8), "future layout")
        body = read(".text", start, end - start)
        (symbols, code, reloc), = [
            f for f in functions if name in f[0][0] and "closure" in f[0][0]
            and "drop_in_place" not in f[0][0] and "mybin11transaction" in f[0][0]]
        rels = [dict(offset=o, type=k, addend=a, width=4) for o, k, a in reloc]
        result = measure(body, start, end, code, rels)
        controls(body, start, end, code, rels)
        # Actual #115 references, including the second jump table's +16 offset.
        refs = [start + o + 4 + struct.unpack_from("<i", body, o)[0] for o, _, _ in reloc]
        require([v for v, (_, k, _) in zip(refs, reloc) if k == 4][:4] ==
                [0x2a06530, 0x2a06710, lookup, 0x2a0c920], "call sequence")
        require(read(".rodata", 0x4566e0, 16) == (4).to_bytes(16, "little")
                and 0x4566e0 in refs, "pending tag")
        locations = []
        for va in locs:
            require(va in refs, "missing source reference")
            length, line, col = struct.unpack("<QII", read(".data.rel.ro", va + 8, 16))
            file = read(".rodata", pointers[va], length).decode()
            locations.append([hex(va), file, line, col])
        rows.append(dict(name=name, symbol=symbols[0], start=start, end=end,
                         fde=fde, vtable_slot=hex(slot), layout=layout, locations=locations,
                         source_offset=len(bodies), source_body_sha256=digest(code),
                         target_body_sha256=digest(body), relocations=rels,
                         target_references=list(map(hex, refs)), comparison=result))
        bodies.extend(code)
        print(hex(start), name, len(code), "raw equal", result["raw_equal_bytes"],
              "relocations", len(rels), "non-relocation differences", 0)
    inputs = [SOURCE, HERE / "harness.rs", PRIOR / "harness/mybin/src/main.rs",
              PRIOR / "harness/mylib/src/lib.rs"]
    doc = dict(packet=HERE.name, component="evm-rpc", issue=3922, target_sha256=SHA,
               compiler=version, inputs={str(p.relative_to(ROOT)): digest(p.read_bytes())
                                         for p in inputs}, records=rows)
    for name, value in [("records.json", (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode()),
                        ("bodies.bin", bytes(bodies))]:
        if args.write:
            (HERE / name).write_bytes(value)
        else:
            require((HERE / name).read_bytes() == value, f"rebuild drift: {name}")


if __name__ == "__main__":
    main()
