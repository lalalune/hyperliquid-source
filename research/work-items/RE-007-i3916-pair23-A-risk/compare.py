"""Offline RE-007 #3916. Read ELF/VAs statically and rebuild the owned Rayon collector."""
import argparse
import hashlib
import json
import os
import struct
import subprocess
import tempfile
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP, CS_OP_IMM
from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
LINUX = "x86_64-unknown-linux-gnu"
FDE = {
    "fold": (0x24e5d00, 647, 0x111a3e4),
    "split": (0x29f9d30, 808, 0xd781c8),
    "join": (0x2951bf0, 1618, 0x115b8c8),
    "caller": (0x2a03d80, 297, 0x116909c),
}
EDGES = {
    0x2a03e16: 0x29f9d30, 0x29f9d9f: 0x24e5d00, 0x29f9eb7: 0x2951bf0,
    0x2951da8: 0x29f9d30, 0x2951f82: 0x29f9d30, 0x2a03e24: 0x29f00f0,
    0x2a03e7c: 0x29f00f0,
}
SLOTS = {
    0x2a03e5b: 0x6444098, 0x29f9f86: 0x6445198,
    0x24e5f1d: 0x6437528, 0x24e5f2c: 0x6431400,
    0x24e5e57: 0x64e5f70, 0x2a03e3d: 0x64df4a0, 0x2a03e95: 0x64df4a0,
}
EXPECT = {
    0x6444098: ("rayon/src/vec.rs", 197, 9), 0x6445198: ("rayon/src/vec.rs", 221, 35),
    0x6437528: ("l1/src/books.rs", 14, 16),
    0x6431400: ("l1/src/clearinghouse/oracle/oracle.rs", 438, 18),
}
ANCHORS = {
    0x2a03dbc: "48c744241000000000",  # zero saved input length
    0x2a03dc5: "4c392c24", 0x2a03dc9: "0f8285000000",
    0x2a03e37: "48c1e603", 0x2a03e8f: "48c1e603",
    0x24e5de3: "48ba4b598638d6c56d34", 0x24e5df8: "4869d210270000",
    0x24e5e5f: "48837c241800", 0x24e5e65: "0f94442407",
    0x24e5ec1: "48891cc8", 0x24e5ec5: "48896cc808", 0x24e5ed0: "f20f1144c810",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def inspect_target():
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    functions, insns = {}, {}
    with open("artifacts/node/115/hl-node", "rb") as stream:
        require(hashlib.file_digest(stream, "sha256").hexdigest() == DIGEST, "target")
        stream.seek(0)
        elf = ELFFile(stream)

        def read(va, size):
            stream.seek(next(elf.address_offsets(va, size)))
            return stream.read(size)

        for name, (va, size, record) in FDE.items():
            length, cie, delta, extent = struct.unpack("<IIiI", read(record, 16))
            require(length >= 12 and cie and record + 8 + delta == va and extent == size, name)
            raw = read(va, size)
            code = {i.address: i for i in decoder.disasm(raw, va)}
            require(sum(i.size for i in code.values()) == size, name)
            for i in code.values():
                if i.group(CS_GRP_JUMP) and i.operands[0].type == CS_OP_IMM:
                    require(i.operands[0].imm in code, "branch")
            insns.update(code)
            functions[name] = dict(start=hex(va), end=hex(va + size), size=size, fde=hex(record),
                                   sha256=hashlib.sha256(raw).hexdigest(), instructions=len(code))

        for site, dest in EDGES.items():
            i = insns[site]
            require(i.mnemonic == "call" and i.operands[0].imm == dest, hex(site))
        for site, slot in SLOTS.items():
            i = insns[site]
            require(i.mnemonic in ("lea", "call") and site + i.size + i.disp == slot, hex(site))
        for site, raw in ANCHORS.items():
            require(insns[site].bytes.hex() == raw, hex(site))
        slots = {off: val for off, kind, val in struct.iter_unpack(
            "<QQq", elf.get_section_by_name(".rela.dyn").data()) if kind == 8 and off in SLOTS.values()}
        require(slots[0x64e5f70] == 0x44d9060 and slots[0x64df4a0] == 0x635de30, "GOT")
        locations = {}
        for pointer, (suffix, line, col) in EXPECT.items():
            _, length, row, column = struct.unpack("<QQII", read(pointer, 24))
            require(read(slots[pointer], length).endswith(suffix.encode()) and
                    (line, col) == (row, column), "location")
            locations[hex(pointer)] = [hex(slots[pointer]), suffix, row, column]
        assertion = read(0x6021b1, 47)
        i = insns[0x2a03e54]
        require(i.address + i.size + i.disp == 0x6021b1 and
                assertion == b"assertion failed: vec.capacity() - start >= len", "capacity")
        selected = {hex(a): [i.bytes.hex(), i.mnemonic, i.op_str] for a, i in insns.items()
                    if a in EDGES or a in SLOTS or a in ANCHORS or a == 0x2a03e54}
        return dict(sha256=DIGEST, functions=functions, instructions=selected, locations=locations,
                    assertion=assertion.decode(), relative={hex(k): hex(v) for k,v in slots.items()})


def classify(name):
    if name.startswith("_RINvY") and "15FilterMapFolder" in name and "12consume_iter" in name:
        return "fold"
    if name.startswith("_RINvNvNtNt") and "24bridge_producer_consumer6helper" in name:
        return "split"
    if name.startswith("_RNCINvNt") and "12join_context" in name:
        return "join"
    if "23IndexedParallelIterator13with_producer" in name and "8IntoIter" in name:
        return "with_producer"
    if "13DrainProducer" in name and "9fold_with" in name:
        return "fold_with"


def measure(directory):
    rows = []
    for path in sorted(directory.glob("*.o")):
        with path.open("rb") as stream:
            elf = ELFFile(stream)
            require(elf["e_machine"] == "EM_X86_64" and elf["e_type"] == "ET_REL", "object")
            for symbol in elf.get_section_by_name(".symtab").iter_symbols():
                name = symbol.name
                if symbol["st_info"]["type"] != "STT_FUNC" or not symbol["st_size"]:
                    continue
                role = classify(name)
                if not role:
                    continue
                data = elf.get_section(symbol["st_shndx"]).data()
                start, size = symbol["st_value"], symbol["st_size"]
                body = data[start:start+size]
                require(len(body) == size, "short body")
                rows.append(dict(role=role, size=size, symbol=name, sha256=hashlib.sha256(body).hexdigest(),
                                 body=body.hex()))
    return sorted(rows, key=lambda row: (row["role"], row["size"]))


def build(crate, tmp):
    # Declare the existing prefixed jemalloc bindings for object-only inspection.
    # There is no linker invocation or claim for the native allocator.
    env = dict(os.environ, CARGO_BUILD_JOBS="1", CARGO_TARGET_DIR=str(tmp),
               RUSTFLAGS="-Cembed-bitcode=yes -Csymbol-mangling-version=v0")
    cargo = ["cargo", "+1.95.0", "build", "--offline", "--locked", "--release", "--lib",
             "--target", LINUX, "--features", "comparison", "--message-format=json",
             "--config", 'target.x86_64-unknown-linux-gnu.jemalloc.rustc-cfg=["prefixed"]']
    libs = {}
    for line in subprocess.check_output(cargo, env=env, cwd=crate, text=True).splitlines():
        item = json.loads(line)
        if item["reason"] == "compiler-artifact":
            for f in item["filenames"]:
                if f.endswith(".rlib"):
                    libs[item["target"]["name"]] = f
    deps = tmp / LINUX / "release/deps"
    args = ["rustc", "+1.95.0", "--target", LINUX, "--crate-name", "node115_owned_marks",
            "--edition", "2021", "--emit=obj", "--crate-type=lib", "-C", "opt-level=3",
            "-C", "overflow-checks=yes", "-C", "symbol-mangling-version=v0",
            "--cfg", 'feature="comparison"', "-L", f"dependency={deps}"]
    for lib in ["rayon", "tikv_jemallocator", "node115_funding_premium"]:
        args += ["--extern", f"{lib}={libs[lib]}"]
    outputs = {}
    for units in [3, 2]:
        for count in [1, 2]:
            with tempfile.TemporaryDirectory(dir=tmp) as dest:
                subprocess.run(args + ["-C", f"codegen-units={units}", "--out-dir", dest, "lib.rs"],
                               cwd=crate, check=True)
                rows = measure(Path(dest))
            roles = {row["role"] for row in rows}
            require({"join", "split", "with_producer"} <= roles and ("fold" in roles) == (units == 3),
                    f"unexpected split: {roles}")
            require(outputs.setdefault(str(units), rows) == rows, f"unstable {units} CGUs")
        print(units, "CGUs, two identical extractions:", [(r["role"],r["size"]) for r in rows])
    return outputs


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--crate", type=Path, default=Path("src/node115-risk-mark-collect/owned"))
    parser.add_argument("--target-dir", type=Path, required=True)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    print("RE-007-i3916-pair23-A-risk #115", DIGEST, flush=True)
    target = inspect_target()
    print("verified", len(target["functions"]), "FDEs and", len(target["instructions"]), "sites", flush=True)
    results = build(args.crate, args.target_dir.resolve())
    roles = {"fold", "split", "join"}
    eligible = {row["role"] for layout in results.values() for row in layout if
                row["role"] in roles and row["size"] == target["functions"][row["role"]]["size"]}
    require(not eligible, f"aligned candidates require further review: {eligible}")
    record = dict(target=target, candidate=results, masks=[], matched=len(eligible), compared_ranges=len(roles))
    path = PACKET / "records.json"
    if args.write:
        path.write_text(json.dumps(record, indent=2) + "\n")
    require(json.loads(path.read_text()) == record, "retained records differ")
    print("0/3 equal extents at fold, split and join. No byte masks or credit.")
