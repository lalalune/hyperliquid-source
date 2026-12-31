"""Rebuild #3922's two #115 limiter functions offline. Never execute either ELF."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SRC = ROOT / "src/evm-rpc/src"
INPUTS = [SRC / "permit_pools.rs", SRC / "limiter.rs", HERE / "harness.rs", HERE / "support.rs"]
TARGET = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SPECS = [
    ("init", 0x175ceb0, 0x175d24e, 0x64e22a8, 0x2e37647,
     [0x16e5710, 0x16eeaa0, 0x1757b10, 0x63f0a50], [0x640f7d0, 0x640f7b8]),
    ("select", 0x175d250, 0x175d4f2, 0x64e22b0, 0x2a3549a,
     [0x16e5ba0, 0x63f0a50, 0x63f0a50, 0x63f0a50], [0x640f7e8]),
]
sys.path[:0] = [str(ROOT / "tools"), str(HERE.parent / "RE-002-node115-std-census")]
from byte_progress import compare, digest, require
from census import object_functions
from elf_index import sections
from fde_extents import eh_frame_records


def build(path):
    for source in INPUTS:
        (path / source.name).write_bytes(source.read_bytes())
    flags = ["rustc", "+1.95.0", "--edition=2021", "-O", "-C", "overflow-checks=yes",
             "-C", "codegen-units=1"]
    subprocess.run(flags + ["--crate-type=rlib", "support.rs"], cwd=path, check=True)
    subprocess.run(flags + ["--extern", "support=libsupport.rlib", "--crate-name", "lim",
                            "-C", "lto=thin", "-C", "save-temps", "harness.rs", "-o", "limbin"],
                   cwd=path, check=True)
    obj, = path.glob("limbin.lim*.rcgu.o")
    return list(object_functions(obj.read_bytes()))


def measure(data, start, end, code, rels):
    require(len(code) == end - start, "limiter extent mismatch")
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
    for name, start, end, slot, caller, calls, locs in SPECS:
        fde, = [f for f in fdes if f["start"] == start]
        require(fde["end"] == end and pointers[slot] == start, "FDE or GOT entry")
        insn = read(".text", caller, 6)
        require(insn[:2] == bytes.fromhex("ff15") and
                caller + 6 + struct.unpack_from("<i", insn, 2)[0] == slot, "caller")
        body = read(".text", start, end - start)
        (symbols, code, reloc), = [
            f for f in functions if f"{len(name)}{name}17h" in f[0][0]
            and f[0][0].startswith("_ZN3lim")]
        rels = [dict(offset=o, type=k, addend=a, width=4) for o, k, a in reloc]
        result = measure(body, start, end, code, rels)
        controls(body, start, end, code, rels)
        require(all(k in (2, 4, 9) and a == -4 for _, k, a in reloc), "relocation kind")
        refs = [start + o + 4 + struct.unpack_from("<i", body, o)[0] for o, _, _ in reloc]
        require([v for v, (_, k, _) in zip(refs, reloc) if k == 4] ==
                calls, "call sequence")
        require(refs.count(0x64df480) == 2 and refs.count(0x64e0b18) == 2,
                "allocation and error-report sites")
        require(0x443c67 in refs and read(".rodata", 0x443c68, 40) ==
                b"Last load of FileModTimeTracker failed: ", "error format")
        if name == "init":
            require(0x640f800 in refs and read(".rodata", pointers[0x640f800], 14)
                    == b"evm_rpc_config", "configuration name")
            require(0x43ec01 in refs and read(".rodata", 0x43ec04, 23)
                    == b"/file_mod_time_tracker/", "tracker directory")
        locations = []
        for va in locs:
            require(va in refs, "missing source reference")
            length, line, col = struct.unpack("<QII", read(".data.rel.ro", va + 8, 16))
            file = read(".rodata", pointers[va], length).decode()
            locations.append([hex(va), file, line, col])
        rows.append(dict(name=name, symbol=symbols[0], start=start, end=end,
                         fde=fde, got_slot=hex(slot), caller=hex(caller), locations=locations,
                         source_offset=len(bodies), source_body_sha256=digest(code),
                         target_body_sha256=digest(body), relocations=rels,
                         target_references=list(map(hex, refs)),
                         relative_addends={hex(v): hex(pointers[v]) for v in refs if v in pointers},
                         comparison=result))
        bodies.extend(code)
        print(hex(start), name, len(code), "raw equal", result["raw_equal_bytes"],
              "relocations", len(rels), "non-relocation differences", 0)
    doc = dict(packet=HERE.name, component="evm-rpc", issue=3922, target_sha256=SHA,
               compiler=version, inputs={str(p.relative_to(ROOT)): digest(p.read_bytes())
                                         for p in INPUTS}, records=rows)
    for name, value in [("records.json", (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode()),
                        ("bodies.bin", bytes(bodies))]:
        if args.write:
            (HERE / name).write_bytes(value)
        else:
            require((HERE / name).read_bytes() == value, f"rebuild drift: {name}")


if __name__ == "__main__":
    main()
