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
from fde_extents import fde_extents

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PRIOR = "RE-001-node115-wave20-unattributed-a-census"
HARNESS = "thinlto_sv2"
INPUTS = {
    "Cargo.lock": "cc32fa6f79c41c83cb177e2794d2faea7c64c2170b718123bc924089fc34eadc",
    "Cargo.toml": "2dbe2d279e78085cf25e29d563b09d35fcad73de29025ff0405d95ca81e4cfbb",
    "src/main.rs": "7ce2b0d31785c14a53242e6f8f28c08fe56ee53e217bc0c241e0cc4855477dd3",
}
REJECTED = "b172bb6a5cc0a60cbdf82250669e4d5da4858ae22c7cfe9841db5c904f407393"
INTERPRETER = "thinlto_sv2-1f48a23967b8faa4.thinlto_sv2.aba4b4b649778d93-cgu.01.rcgu.o"
CONTEXT = ("thinlto_sv2-1f48a23967b8faa4.revm_context-648f51e9e063f8ec."
           "revm_context.71ad81cac4be3267-cgu.2.rcgu.o.rcgu.o")
SECTIONS = {
    "lt": (INTERPRETER, 98, "_ZN16revm_interpreter12instructions7bitwise2lt17h57b61099e7b5d04bE",
           "4bddc28f7a6d1efa352ab4d17ad932ddffeab986b0079e9abb2d06abb64ad3d2"),
    "gt": (INTERPRETER, 98, "_ZN16revm_interpreter12instructions7bitwise2gt17hba56f9e2f4fbf83fE",
           "94587e998bc30d936c6abf2ef5ad9dc6653e4462b5b9cbd4b9e8a59fd6087c83"),
    "timestamp": (INTERPRETER, 63, "_ZN16revm_interpreter12instructions10block_info9timestamp17hc57def0ebe44195eE",
                  "a1e6345bfbbaaa2cd4c08d1890da140bcec26befab38f897deba49bb0fd0c3ae"),
    "pop": (INTERPRETER, 22, "_ZN16revm_interpreter12instructions5stack3pop17h20ee066653229345E",
            "c8a6ba788dc413b801f5c7d4f2c788b6394908211122d4282a18e80f4833917a"),
    "empty": (CONTEXT, 26, "_ZN6bitvec6domain23Domain$LT$M$C$T$C$O$GT$5empty17hafcd33fe2ed1c5b7E.llvm.11931396231447128919",
              "017aed82055804c0e0383e268dd0967fdad7feb3dcb2d9bca84ee5579528f0cb"),
    "spanning": (CONTEXT, 27, "_ZN6bitvec6domain23Domain$LT$M$C$T$C$O$GT$8spanning17h11fcae457bb32e19E.llvm.11931396231447128919",
                 "2fc61e87d54f69e0e9f304e96b504f97e91f0eb668a4014916c3f648a21e235c"),
}
OPCODES = {"lt": 0x10, "gt": 0x11, "timestamp": 0x42, "pop": 0x50}
TABLES = (0x6441210, 0x6441f00, 0x6485ef8, 0x6486c60, 0x649eea0)
LEAS = {"empty": 0x5bdf6a3, "spanning": 0x5bdf6ae}


def digest(data):
    return sha256(data).hexdigest()


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def compiler(build, key):
    objname, n, name, expected = SECTIONS[key]
    path, = sorted((build/HARNESS).glob("**/deps/"+objname))
    raw = path.read_bytes()
    elf = ELFFile(BytesIO(raw))
    table = elf.get_section_by_name(".symtab")
    t, = table.get_symbol_by_name(name)
    idx = t["st_shndx"]
    section = elf.get_section(idx)
    code = section.data()
    require(elf["e_machine"] == "EM_X86_64" and elf["e_type"] == "ET_REL" and
            section["sh_flags"] & 4 and t["st_info"]["type"] == "STT_FUNC" and not t["st_value"] and
            len(code) == t["st_size"] == n and digest(code) == expected, "full compiler symbol")
    require(not any(s["sh_type"] in ("SHT_RELA", "SHT_REL") and s["sh_info"] == idx
                    for s in elf.iter_sections()), "unexpected relocation")
    aliases = [s.name for s in table.iter_symbols() if s["st_info"]["type"] == "STT_FUNC" and
               s["st_shndx"] == idx and s["st_size"] == n and not s["st_value"]]
    return code, dict(member=objname, symbol=name, sha256=digest(code), aliases=sorted(aliases))


def compare(args):
    root = args.prior / PRIOR
    for filename, pin in INPUTS.items():
        require(digest((root/"harness"/HARNESS/filename).read_bytes()) == pin, "compiler inputs")
    raw = (root/"rejections.json").read_bytes()
    require(digest(raw) == REJECTED, "Wave 20 controls")
    rejected = {row[0]: row for row in json.loads(raw)["rows"]}
    image = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == TARGET, "original ELF")
    _, intervals, _ = fde_extents(image)
    frames = {f["start"]: f for f in intervals if f["section"] == ".text"}
    elf = ELFFile(BytesIO(image))
    text = elf.get_section_by_name(".text")
    def body(v):
        off = v - text["sh_addr"] + text["sh_offset"]
        return image[off:off+frames[v]["end"]-v]

    methods, raw_hits = {}, {}
    for key in SECTIONS:
        code, info = compiler(args.build, key)
        hits = sorted(v for v, f in frames.items() if f["end"] == v+len(code) and body(v) == code)
        require(len(hits) == {"lt": 2, "gt": 2, "timestamp": 3, "pop": 3}.get(key, 1),
                "complete FDE matches")
        require(not raw_hits.keys() & set(hits), "distinct methods")
        methods[key] = code, dict(info, matches=hits)
        raw_hits.update({q: key for q in hits})

    # Addresses corroborate the method identity only after direct comparisons.
    slots = {addr: q for addr, info, q in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
             if info == 8}
    support, tables, alt = {}, {}, {}
    for base in TABLES:
        table = [slots[base+8*i] for i in range(256)]
        require(all(v in frames for v in table), "complete table of FDE starts")
        tables[base] = digest(struct.pack("<256Q", *table))
        for key, op in OPCODES.items():
            q = table[op]
            if raw_hits.get(q) != key:
                require(base in TABLES[:2] and key in ("lt", "gt"), "opcode lookup")
                code = body(q)
                require(len(code) == {"lt": 101, "gt": 110}[key] and code != methods[key][0],
                        "other implementation")
                alt[q] = dict(symbol=key, length=len(code), sha256=digest(code))
            else:
                support.setdefault(q, []).append(dict(table=base, opcode=op))
        require(table[0x10] != table[0x11], "exchanged instruction control")
    require(len(alt) == 2, "excluded variants")
    caller = 0x5bdf610
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    instructions = {i.address: i for i in cs.disasm(body(caller), caller)}
    for key, site in LEAS.items():
        ins = instructions[site]
        require(ins.size == 7 and ins.mnemonic == "lea" and ins.bytes[2] & 0xc7 == 5, "RIP-relative LEA")
        q = site+7+struct.unpack_from("<i", ins.bytes, 3)[0]
        require(raw_hits.get(q) == key, "address-taken compiler method")
        support[q] = [dict(caller=caller, site=site, caller_sha256=digest(body(caller)))]
    require(support.keys() == raw_hits.keys(), "caller or opcode table confirmation")
    records, blob = [], bytearray()
    for v, key in sorted(raw_hits.items()):
        code, info = methods[key]
        n = len(code)
        native = body(v)
        require(code == native and digest(native) == info["sha256"], "unmasked comparison")
        f = frames[v]
        r = dict(start=v, end=v+n, bytes=n, fde=f["fde"], lsda=f["lsda"],
                 source_body_sha256=info["sha256"], target_body_sha256=digest(native),
                 raw_equal_bytes=n, relocation_bytes=0, controls=n*8+2)
        for index in range(8*n):
            bad = bytearray(code)
            bad[index//8] ^= 1 << (index%8)
            require(bad != native and digest(bad) != digest(native), "bit edit")
        require(code[:-1] != native and code+b"\x00" != native, "extent controls")
        if v in rejected:
            row = rejected[v]
            require(row[1] == v+n and row[2] == "no_tier" and row[3] == len(info["matches"]),
                    "preserved earlier rejection")
            r.update(previous_rejection=row)
        r.update(id=f"node115-revm-raw-{v:x}", source_offset=len(blob), support=support[v], method=key,
                 component="evm" if key in OPCODES else "foundation", dependency="vendored-crates")
        records.append(r)
        blob.extend(code)
    require(len(records) == 12 and len(blob) == 700, "selected extents")
    report = dict(target_sha256=TARGET, inputs=INPUTS, previous_rejections_sha256=REJECTED,
                  harness=HARNESS, methods={k: t for k, (code, t) in methods.items()}, records=records,
                  tables=tables, excluded=alt, bodies_sha256=digest(blob))
    return {"bodies.bin": bytes(blob), "records.json": (json.dumps(report, sort_keys=True, indent=2)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--prior", type=Path, default=PACKET.parent)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in compare(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift "+name)
        print(digest(data), name)
    print(TARGET, "12 complete FDEs, 700 raw bytes, zero relocations, two alternate implementations")
