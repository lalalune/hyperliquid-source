"""Compare complete compiler outputs to node #115 without any placement or normalization."""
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
from byte_progress import compare
from fde_extents import fde_extents

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
V = 0x4e666a0
CALLER = 0x4e9dd50
PRIOR = "RE-002-node115-sysroot-residual-census"
PROBE = "RE-002-node115-hashbrown-insertion-order-raw"
INPUTS = {
    "census.json": "38e8cb00c4889f5e9a790219ffca0b1b254549331307ac4f1e3940e05816acdf",
    "harnesses/rsc6_nodeops_k/c4/Cargo.toml": "fb8069b621af96fcb9b40d2e0fc5df32dbab829e7b7d887cd2b1a3bd89021c1b",
    "harnesses/rsc6_nodeops_k/c4/src/lib.rs": "879c67e9357a596261f301fe4b5dec3ccff34743c6d86b166011ee287e7f162a",
}
INPUT = "adf2ed783fe5e4bc0b6a896ebf176eba119ebadb3e67a94bb40f44ca42a24628"

def digest(data):
    return sha256(data).hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def compiler(path, units):
    methods = {}
    for member in sorted(path.glob("*.o")):
        elf = ELFFile(BytesIO(member.read_bytes()))
        require(elf["e_machine"] == "EM_X86_64" and elf["e_type"] == "ET_REL", "release object")
        for s in elf.get_section_by_name(".symtab").iter_symbols():
            if s["st_info"]["type"] != "STT_FUNC" or "11median3_rec" not in s.name:
                continue
            role, = [role for role in ("order", "prior", "ascending", "signed") if role+"0E" in s.name]
            idx = s["st_shndx"]
            sec = elf.get_section(idx)
            code = sec.data()
            require(s["st_value"] == 0 and s["st_size"] == len(code) and sec["sh_flags"] & 4,
                    "full symbol")
            rels = [rel for rel in elf.iter_sections() if rel["sh_type"] in ("SHT_RELA", "SHT_REL") and
                    rel["sh_info"] == idx]
            fields = []
            if units == 4:
                reloc, = rels
                for r in reloc.iter_relocations():
                    symbol = elf.get_section_by_name(".symtab").get_symbol(r["r_info_sym"])
                    j = r["r_offset"]
                    require(symbol.name == s.name and (r["r_info_type"], r["r_addend"]) == (4, -4)
                            and code[j:j+4] == bytes(4), "recursive PLT32")
                    fields.append(dict(offset=j, kind=4, addend=-4, width=4))
                require(len(fields) == 3, "three recursive fields")
            else:
                require(not rels, "unmodified section without relocations")
            require(role not in methods, "unique projection")
            methods[role] = (code, dict(member=member.name, symbol=s.name, codegen_units=units, relocations=fields))
    require(set(methods) == {"order", "prior", "ascending", "signed"}, "all key projections")
    return methods


def results(args):
    probe = PACKET.parent/PROBE
    require(digest((probe/"rows.rs").read_bytes()) == INPUT, "independent projection")
    builds = {n: compiler(args.build/str(n), n) for n in (1, 4)}
    code, source = builds[1]["order"]
    for name, expected in INPUTS.items():
        require(digest((args.prior/PRIOR/name).read_bytes()) == expected, "caller evidence")
    census = json.loads((args.prior/PRIOR/"census.json").read_bytes())
    prior, = [r for r in census["records"] if r["start"] == CALLER]
    require("hl_n6k4_lib::standin::R12" in prior["demangled"] and prior["harness"] == "rsc6_nodeops_k" and
            prior["generic"].startswith("core::slice::sort::stable::quicksort::quicksort"), "caller")
    image = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == TARGET == census["target"]["sha256"], "node #115")
    frames = {f["start"]: f for f in fde_extents(image)[1] if f["section"] == ".text"}
    text = ELFFile(BytesIO(image)).get_section_by_name(".text")
    base = text["sh_offset"] - text["sh_addr"]
    native = image[base+V:base+frames[V]["end"]]
    require(code == native and len(code) == 230 and digest(native) == digest(code), "direct match")
    require([v for v, f in frames.items() if f["end"] == v+230 and image[v+base:v+base+230] == code] == [V],
            "all equal extents")
    outside = image[base+CALLER:base+frames[CALLER]["end"]]
    require(prior["end"] == frames[CALLER]["end"] and digest(outside) == prior["target_body_sha256"] and
            dict(kind=4, offset=244, width=4, addend=-4) in prior["relocations"], "caller evidence")
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for body, start, sites in ((outside, CALLER, [243]), (native, V, [56, 78, 104])):
        for j in sites:
            inst, = [i for i in md.disasm(body, start) if i.address == start+j]
            require(inst.mnemonic == "call" and inst.size == 5 and inst.bytes[0] == 0xe8 and
                    start+j+5+struct.unpack_from("<i", inst.bytes, 1)[0] == V, "direct call")
    blob, controls = bytearray(), []
    for n, build in builds.items():
        for role, (body, info) in sorted(build.items()):
            if n == 1 and role == "order":
                continue
            require(body != native, "negative projection")
            result = compare(body, native, []) if len(body) == len(native) else None
            controls.append(dict(**info, role=role, length=len(body), source_offset=len(blob),
                                 source_body_sha256=digest(body), comparison=result))
            blob.extend(body)
    for i in range(len(code)*8):
        bad = bytearray(code)
        bad[i//8] ^= 1 << (i%8)
        require(bad != native and digest(bad) != digest(native), "bit control")
    require(code[:-1] != native and code+b"\x00" != native, "extent controls")
    row = dict(id=f"node115-sort-pivot-raw-{V:x}", start=V, end=V+230, dependency="rust-core",
               fde=frames[V]["fde"], source_body_sha256=digest(code), target_body_sha256=digest(native),
               source_offset=0, bytes=230, raw_equal_bytes=230, relocation_bytes=0, **source)
    report = dict(target_sha256=TARGET, inputs=INPUTS, source_sha256=INPUT, recursive_offsets=[56,78,104],
                  caller=CALLER, site=CALLER+243, caller_sha256=digest(outside), records=[row],
                  controls=controls, controls_sha256=digest(blob), bodies_sha256=digest(code))
    return {"bodies.bin": code, "alternatives.bin": bytes(blob),
            "records.json": (json.dumps(report, sort_keys=True, indent=2)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--prior", type=Path, default=PACKET.parent)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in results(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes() == data, "replay drift "+name)
        print(digest(data), name)
    print(TARGET, hex(V), "230/230 exact bytes, no relocations, three recursive calls, one outside caller")
