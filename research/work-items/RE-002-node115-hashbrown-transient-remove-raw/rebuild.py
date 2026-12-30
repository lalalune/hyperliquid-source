"""Recheck the RE-011 erase candidate against a second ThinLTO compiler section."""
import argparse
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import fde_extents

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PHYSICAL = "src/node115-transient-rollback-branches/physical"
TREE = "978075e9a0c69041bdacf5994cf784fb22f74813bc73aa91a57e35a53491572a"
EARLIER = "research/work-items/RE-011-node115-transient-rollback-branches/inner-remove-i3918"
MANIFEST = "37f75fd20a889639aef04e6cc09824b8d9da0be6965f76f7d5c502aafa7cdb31"
WAVE = "RE-001-node115-wave20-unattributed-a-census/harness/thinlto_w3_matrix"
INPUTS = {
    "Cargo.lock": "898d3b0c71e4b2cbcb06622139537647d36530a01bcbd0fb474a2e10db714a59",
    "Cargo.toml": "f429c8700bc159827b526caec1e2961e8b7c0230d51211ef5abaeb11cfabfe10",
    "src/main.rs": "5d12c7adef93db9aa382d28236dda8b0390c67c478a7275cd7889b9e47e3a0ee",
}
EXPECTED = "1983d812acbbf699b66095f36641458c32480142b4731f055eaa89eb0550185d"
MATRIX = "thinlto_w3_matrix-9687c6abb9b381c6.thinlto_w3_matrix.57b39ddfe715056c-cgu.04.rcgu.o"
TABLE = "_ZN9hashbrown3raw21RawTable$LT$T$C$A$GT$12remove_entry17h1a3b8992da2e927dE"
SYMBOL = "_ZN35node115_transient_rollback_physical6remove13remove_hashed17h0595831b27fa3e2aE"


def digest(data):
    return sha256(data).hexdigest()


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def compiled(path, name):
    elf = ELFFile(BytesIO(path.read_bytes()))
    t, = elf.get_section_by_name(".symtab").get_symbol_by_name(name)
    idx = t["st_shndx"]
    sec = elf.get_section(idx)
    code = sec.data()
    require(elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64" and sec["sh_flags"] & 4 and
            t["st_info"]["type"] == "STT_FUNC" and not t["st_value"] and
            t["st_size"] == len(code) == 348, "whole compiler section")
    require(not any(s["sh_type"] in ("SHT_RELA", "SHT_REL") and s["sh_info"] == idx
                    for s in elf.iter_sections()), "unexpected relocation")
    return code


def compare(args):
    # Read both actual compiler sections before opening any comparison image.
    physical, = (args.build/"release/deps").glob("node115_transient_rollback_physical-*.o")
    matrix, = (args.matrix/"thinlto_w3_matrix").glob("**/deps/"+MATRIX)
    code = compiled(physical, SYMBOL)
    other = compiled(matrix, TABLE)
    require(code == other and digest(code) == EXPECTED, "release and ThinLTO agreement")
    root = args.source/PHYSICAL
    tree = sha256()
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root)
        if path.is_file() and rel.parts[0] != "target":
            tree.update(rel.as_posix().encode()+b"\0"+sha256(path.read_bytes()).digest())
    require(tree.hexdigest() == TREE, "pinned physical crate")
    for name, pin in INPUTS.items():
        require(digest((args.prior/WAVE/name).read_bytes()) == pin, "ThinLTO inputs")
    manifest = (args.source/EARLIER/"MANIFEST.sha256").read_bytes()
    require(digest(manifest) == MANIFEST, "earlier comparison manifest")
    for line in manifest.decode().splitlines():
        pin, name = line.split("  ")
        require(digest((args.source/name).read_bytes()) == pin, "earlier evidence "+name)
    lines = (args.source/EARLIER/"offline.log").read_text(encoding="utf-8").splitlines()
    outputs = [bytes.fromhex(lines[i+1]) for i, line in enumerate(lines) if line == EXPECTED]
    require(outputs == [code, code], "both earlier release checks")

    image = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == TARGET, "original ELF")
    _, intervals, _ = fde_extents(image)
    frames = {f["start"]: f for f in intervals if f["section"] == ".text"}
    text = ELFFile(BytesIO(image)).get_section_by_name(".text")
    def body(v):
        offset = v - text["sh_addr"] + text["sh_offset"]
        return image[offset:offset+frames[v]["end"]-v]

    v, end = 0x5be1140, 0x5be129c
    native = body(v)
    require(frames[v]["end"] == end and len(native) == len(code) and code == native and
            digest(native) == EXPECTED, "unmodified full section")
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    caller = 0x5be3340
    site = 0x5be33ca
    ins, = [i for i in cs.disasm(body(caller), caller) if i.address == site]
    require(ins.mnemonic == "call" and ins.size == 5 and ins.bytes[0] == 0xe8 and
            site+5+struct.unpack_from("<i", ins.bytes, 1)[0] == v, "transient storage caller")
    for j in range(8*len(code)):
        bad = bytearray(code)
        bad[j//8] ^= 1 << (j%8)
        require(bad != native and digest(bad) != EXPECTED, "bit edit")
    require(code[:-1] != native and code+b"\x00" != native, "extent controls")
    row = dict(id="node115-transient-inner-remove-5be1140", component="evm", dependency="vendored-crates",
               start=v, end=end, fde=frames[v]["fde"], source_offset=0, bytes=len(code),
               target_body_sha256=digest(native), source_body_sha256=digest(code), raw_equal_bytes=len(code),
               relocation_bytes=0, controls=8*len(code)+2, symbol=SYMBOL, member=physical.name,
               caller=caller, caller_sha256=digest(body(caller)), call=site)
    doc = dict(target_sha256=TARGET, bodies_sha256=digest(code), earlier=EARLIER, earlier_manifest=MANIFEST,
               physical=PHYSICAL, source_tree=TREE, independent=dict(symbol=TABLE, member=MATRIX,
               sha256=digest(other), inputs=INPUTS, path=WAVE), records=[row])
    return {"bodies.bin": code, "records.json": (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("matrix", type=Path)
    parser.add_argument("--source", type=Path, default=ROOT)
    parser.add_argument("--prior", type=Path, default=PACKET.parent)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in compare(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift "+name)
        print(digest(data), name)
    print(TARGET, "one full FDE, 348 raw bytes, zero relocations, 2786 controls")
