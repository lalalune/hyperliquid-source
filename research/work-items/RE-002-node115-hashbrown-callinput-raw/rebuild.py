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
PRIOR = "RE-002-node115-thinlto-wave2-census/w2b"
OTHER = "RE-002-node115-hashbrown-writer-dispatch-raw/records.json"
WITNESS = "RE-002-node115-zforks-wave2-byte-matches/records.json"
INPUTS = {
    PRIOR+"/Cargo.toml": "b4b68e2e594ee88e14e7775ddcabcc2fd83d64fa45f8d6e5d47570de6b944463",
    PRIOR+"/Cargo.lock": "43169298e1e24882dc36e5a5bb11e35e3026334ada8122cd64d75defeba3b3d7",
    PRIOR+"/src/main.rs": "0d08822f213a6c1e7043fc16a1088b0b0f5e9921ea8ef3966e1a004aea4c0728",
    OTHER: "2a22e238db6c098fb43ee0e4253c83cbf2834bd11df1623cb77829c0fe85fdd8",
    WITNESS: "b3f643823291f485f50fada6b8d3040aa80759934ef1a6b4316b8c290d7f3795",
}
MEMBER = "thinlto_w2b-0ff057be855b225a.thinlto_w2b.77283dc3a18e1c8e-cgu.02.rcgu.o"
NAME = "revm_interpreter..interpreter_action..call_inputs..CallInput"
DROP = "_ZN4core3ptr81drop_in_place$LT$"+NAME+"$GT$17hbb82e7dcae521a31E"
DEBUG = "_ZN97_$LT$"+NAME+"$u20$as$u20$core..fmt..Debug$GT$3fmt17h655019b5a90ce914E"
LABELS = (b"Bytes", b"SharedBuffer")


def digest(data):
    return sha256(data).hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def compiler(build):
    raw = (build/"x86_64-unknown-linux-gnu/release/deps"/MEMBER).read_bytes()
    obj = ELFFile(BytesIO(raw))
    require(obj["e_machine"] == "EM_X86_64" and obj["e_type"] == "ET_REL", "release object")
    table = obj.get_section_by_name(".symtab")
    drop, = table.get_symbol_by_name(DROP)
    debug, = table.get_symbol_by_name(DEBUG)
    for s in (drop, debug):
        sec = obj.get_section(s["st_shndx"])
        require(not s["st_value"] and s["st_info"]["type"] == "STT_FUNC" and
                sec["sh_flags"] & 4 and len(sec.data()) == s["st_size"], "complete function")
    code = obj.get_section(drop["st_shndx"]).data()
    require(len(code) == 30 and debug["st_size"] == 581, "method lengths")
    dispatch = []
    labels = []
    for sec in obj.iter_sections():
        if sec["sh_type"] not in ("SHT_REL", "SHT_RELA"):
            continue
        idx = sec["sh_info"]
        require(idx != drop["st_shndx"], "no drop relocation")
        if idx == debug["st_shndx"]:
            for r in sec.iter_relocations():
                symbol = table.get_symbol(r["r_info_sym"])
                if symbol["st_info"]["type"] == "STT_SECTION" and r["r_info_type"] == 2:
                    data = obj.get_section(symbol["st_shndx"]).data()
                    if data in LABELS:
                        require(r["r_addend"] == -4, "PC32 label")
                        labels.append(dict(offset=r["r_offset"], value=data.decode()))
        if sec.name.startswith(".rela.data.rel.ro"):
            fields = [(r["r_offset"], table.get_symbol(r["r_info_sym"])["st_shndx"],
                       r["r_info_type"], r["r_addend"]) for r in sec.iter_relocations()]
            if fields == [(0, drop["st_shndx"], 1, 0), (24, debug["st_shndx"], 1, 0)]:
                layout = struct.unpack("<QQQQ", obj.get_section(idx).data())
                require(layout == (0, 32, 8, 0), "CallInput layout")
                dispatch.append(sec.name)
    table_name, = dispatch
    require(tuple(item["value"].encode() for item in labels) == LABELS, "variant strings")
    return code, dict(member=MEMBER, drop=DROP, debug=DEBUG, debug_length=debug["st_size"],
                      table=table_name, receiver=32, alignment=8, variant_fields=labels)


def variants(image, body, start, rodata):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    instructions = list(md.disasm(body, start))
    labels, branch = [], None
    for i, j in zip(instructions, instructions[1:]):
        if i.mnemonic == "cmp" and i.op_str == "qword ptr [rdi], 0" and j.mnemonic == "je":
            branch = j.operands[0].imm
        if i.mnemonic != "lea" or "rsi, [rip" not in i.op_str or j.mnemonic != "mov":
            continue
        if j.reg_name(j.operands[0].reg) != "edx" or j.operands[1].type != capstone.x86.X86_OP_IMM:
            continue
        n = j.operands[1].imm
        address = i.address+i.size+i.disp
        if not rodata["sh_addr"] <= address <= rodata["sh_addr"]+rodata["sh_size"]-n:
            continue
        off = address+rodata["sh_offset"]-rodata["sh_addr"]
        if image[off:off+n] in LABELS:
            labels.append(dict(site=i.address, address=address, length=n, value=image[off:off+n].decode()))
    if tuple(row["value"].encode() for row in labels) != LABELS or not branch:
        return None
    require(labels[0]["site"] < branch <= labels[1]["site"], "zero discriminant skips Bytes")
    return dict(zero_branch=branch, variants=labels)


def results(args):
    for path, pin in INPUTS.items():
        require(digest((args.prior/path).read_bytes()) == pin, "prior digest "+path)
    prior = json.loads((args.prior/OTHER).read_bytes())
    witness = json.loads((args.prior/WITNESS).read_bytes())
    known, = [r for r in witness["records"] if r["start"] == 0x3d39150]
    require(NAME in known["symbol"] and "fmt..Debug" in known["symbol"], "existing witness")
    old = {r["start"]: r for r in prior["records"]+prior["excluded"] if r["role"] == "drop"}
    code, source = compiler(args.build)
    image = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == TARGET == prior["target_sha256"], "node #115")
    elf = ELFFile(BytesIO(image))
    text, rodata, relro = [elf.get_section_by_name(n) for n in (".text", ".rodata", ".data.rel.ro")]
    frames = {f["start"]: f for f in fde_extents(image)[1] if f["section"] == ".text"}
    base = text["sh_offset"]-text["sh_addr"]
    dynamic = {a: v for a, info, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
               if info == 8 and relro["sh_addr"] <= a < relro["sh_addr"]+relro["sh_size"]}
    def body(v):
        return image[base+v:base+frames[v]["end"]]
    hits = {v for v, f in frames.items() if f["end"] == v+len(code) and body(v) == code}
    require(hits == old.keys() and len(hits) == 4, "all compiler twins")
    records, excluded, blob = [], [], bytearray()
    for v in sorted(hits):
        native = body(v)
        require(digest(native) == digest(code) == old[v]["source_body_sha256"], "unaltered section")
        slot, = [a for a, target in dynamic.items() if target == v]
        size, align = struct.unpack_from("<QQ", image, slot+8+relro["sh_offset"]-relro["sh_addr"])
        address = dynamic[slot+24]
        method = body(address)
        labels = variants(image, method, address, rodata)
        row = dict(start=v, end=v+30, bytes=30, raw_equal_bytes=30, relocation_bytes=0, fde=frames[v]["fde"],
                   source_body_sha256=digest(code), target_body_sha256=digest(native), table=slot, size=size,
                   alignment=align, method=address, method_bytes=len(method), method_sha256=digest(method),
                   method_evidence=labels, previous=old[v])
        if address == known["start"]:
            require(digest(method) == known["target_body_sha256"] and frames[address]["end"] == known["end"],
                    "zforks Debug")
            row["previous_debug_symbol"] = known["symbol"]
        for i in range(240):
            bad = bytearray(code)
            bad[i//8] ^= 1 << (i%8)
            require(bad != native and digest(bad) != digest(native), "bit control")
        require(code[:-1] != native and code+b"\x00" != native, "extent controls")
        if (size, align) != (source["receiver"], source["alignment"]) or not labels:
            excluded.append(row)
            continue
        require(len(method) != source["debug_length"], "separate Debug extent")
        row.update(id=f"node115-callinput-raw-{v:x}", dependency="rust-core", source_offset=len(blob), symbol=DROP)
        records.append(row)
        blob.extend(code)
    require([r["start"] for r in records] == [0x2ca45b0, 0x3d12bd0] and
            [r["start"] for r in excluded] == [0x1469f30, 0x38ff030], "dispatch controls")
    report = dict(target_sha256=TARGET, inputs=INPUTS, compiler=source, records=records, excluded=excluded,
                  bodies_sha256=digest(blob))
    return {"bodies.bin": bytes(blob), "records.json": (json.dumps(report, sort_keys=True, indent=2)+"\n").encode()}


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
    print(TARGET, "2 FDEs 60/60 raw bytes, two CallInput tables, two excluded aliases, zero placements")
