"""REVM BLOCKHASH caller comparisons for Linux x86-64 #115."""
import argparse
import importlib.util
import io
import json
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile

from build import CASES, HERE, host

CONTROL, pinned = host.CONTROL, host.pinned

if not __debug__:
    raise RuntimeError("Run without -O")

path = CONTROL/"compare.py"
pinned(path, "2fb06f58ef7635c27ac775f2aa51e56d925993a94dabee11d8791a73797dd6dd")
spec = importlib.util.spec_from_file_location("revm_control", path)
control = importlib.util.module_from_spec(spec)
spec.loader.exec_module(control)
vt = control.vt
OP = 0x40
U = 0x43319a0
PEERS = (0x29951e0,0x4f04fc0)
FIELD = dict(offset=266,width=4,kind=9,addend=-4)
REGISTER = [65,83,128,131,171,207]
ORDER = list(range(253,264))


def classify(name):
    if "revm_interpreter12instructions4host9blockhash17h" in name:
        return "blockhash"
    if "provider..Provider" in name and "DatabaseRef$GT$14block_hash_ref17h" in name:
        return "standin"


def probe(root,tag,meta):
    paths = sorted(root.glob("*.o"))
    assert {p.name:vt.digest(p.read_bytes()) for p in paths} == meta["objects"]
    assert meta["variant"] == CASES[tag]
    table = root/"table.merged"
    slots,_,markers = control.compiler(table,"41.0.0")
    merged = table.read_bytes()
    elf = ELFFile(io.BytesIO(merged))
    layout = struct.unpack("<12Q",elf.get_section_by_name(".rodata.LAYOUT").data())
    assert (layout[3]+layout[6],layout[6]+layout[9]) == (0x250,0x258)
    assert (layout[8],layout[10],layout[11]) == (0x270,0x128,8)
    found = vt.objects(paths,classify)
    (m,code), = [item for item in found if item[0]["family"] == "blockhash"]
    (db,standin), = [item for item in found if item[0]["family"] == "standin"]
    assert len(code) == 354 and len(standin) == 588
    assert m["section"] == ".text."+m["symbol"] and m["object"].startswith("run.libtable.")
    assert db["section"] == ".text."+db["symbol"] and db["object"].startswith("run.libprovider.")
    assert slots[OP] == (m["section"],code)
    assert [i for i,s in slots.items() if s == slots[OP]] == [OP]
    assert m["relocations"] == [dict(FIELD,symbol=db["symbol"])]
    assert elf.get_section_by_name(db["section"]).data() == standin
    rela = elf.get_section_by_name(".rela"+m["section"])
    rel, = rela.iter_relocations()
    assert (rel["r_offset"],rel["r_info_type"],rel["r_addend"]) == (266,9,-4)
    callee = elf.get_section(rela["sh_link"]).get_symbol(rel["r_info_sym"])
    assert callee.name == db["symbol"] and callee["st_size"] == len(standin)
    assert elf.get_section(callee["st_shndx"]).name == db["section"]
    op = b"\x48\x8b\xb6"+struct.pack("<I",layout[8]+layout[10])
    assert code.count(op) == 1 and code.index(op) == (252 if tag=="single" else 257)
    assert code[264:270] == b"\xff\x15"+bytes(4)
    m.update(length=len(code),body_sha256=vt.digest(code))
    db.update(length=len(standin),body_sha256=vt.digest(standin))
    return slots,dict(method=m,standin=db,markers=markers,layout=layout,merged_sha256=vt.digest(merged))


def inspect(root):
    inputs = json.loads((root/"inputs.json").read_bytes())
    builds,variants = {},{}
    for tag in CASES:
        variants[tag],builds[tag] = probe(root/tag,tag,inputs[tag])
    target = vt.Image(Path("artifacts/node/115/hl-node"),vt.TARGET)
    tables = []
    for a in control.locate(target,variants["single"]):
        refs,markers = control.trace(target,a)
        assert all(row["markers"] == markers for row in builds.values())
        sites = [target.rel[a+8*i] for i in range(256)]
        assert all(u in target.frames for u in sites)
        chosen = {i:sites[i] for i in (OP,0x32,0x3a,0x46)}
        assert all(sites.count(u) == 1 for u in chosen.values())
        for i in (0x32,0x3a,0x46):
            assert all(v[i][1] == target.body(sites[i]) for v in variants.values())
        tables.append(dict(base=a,slots=chosen,metadata=refs,locations=markers))
    print("Five complete tables, 64 anchors, four source positions and three host opcodes each")
    selected = [r["base"] for r in tables if r["slots"][OP] == U]
    assert selected == [0x6485ef8,0x6486c60]
    assert {r["slots"][OP] for r in tables} == {U,*PEERS,0x2995350}
    native = target.body(U)
    code = variants["single"][OP][1]
    controls = []
    for tag,v in variants.items():
        probe_body = v[OP][1]
        for u in (U,*PEERS):
            other = target.body(u)
            chk = vt.compare(probe_body,other,[FIELD])
            misses = [] if tag == "single" else list(REGISTER)
            if (u == U) != (tag == "single"):
                misses.extend(ORDER)
            assert chk["non_relocation_difference_offsets"] == misses
            assert chk["raw_equal_bytes"] == 350-len(misses)
            assert chk["relocation_qualified"] == (u == U and tag == "single")
            print(tag,hex(u),chk["raw_equal_bytes"],"of",len(other),"raw,",len(misses),"literal differences")
            if misses:
                controls.append(dict(variant=tag,start=u,comparison=chk,source_sha256=vt.digest(probe_body),
                                     target_sha256=vt.digest(other)))
    assert len(target.body(0x2995350)) == 869
    vt.negative_controls(code,native,[FIELD])
    assert not vt.compare(code,target.read(target.text,U+1,len(code)),[FIELD])["relocation_qualified"]
    for a in selected:
        for i in range(256):
            if i == OP:
                continue
            other = target.body(target.rel[a+8*i])
            assert len(other) != len(code) or not vt.compare(code,other,[FIELD])["relocation_qualified"]
    print("Rejected 350 one-bit mutations, a field omission, a one-byte shift and 510 wrong roles")
    slot = control.field(native,U,FIELD["offset"])
    u = target.rel[slot]
    downstream = target.body(u)
    provider = builds["single"]["standin"]
    assert (slot,u,len(downstream)) == (0x64e6450,0x43c8b20,920)
    assert len(downstream) != provider["length"]
    for peer in PEERS:
        assert control.field(target.body(peer),peer,FIELD["offset"]) == slot
    edge = dict(offset=FIELD["offset"],slot=slot,callee=u,compiler_length=provider["length"],
                compiler_sha256=provider["body_sha256"],target_length=len(downstream),
                target_sha256=vt.digest(downstream))
    print("Open R_X86_64_GOTPCREL at +266. Observed slot",hex(slot),"leads to",hex(u))
    print("Stand-in provider 588 bytes versus 920 in the native image. No provider or call credit")
    check = vt.compare(code,native,[FIELD])
    row = dict(id=f"node115-tokio-revm-blockhash-{U:x}",opcode=OP,role="blockhash",variant="single",
               tables=selected,start=U,end=target.frames[U],source_offset=0,
               source_body_sha256=vt.digest(code),target_body_sha256=vt.digest(native),
               relocations=[FIELD],comparison=check,observations=[edge])
    proof = dict(target_sha256=target.sha,archive_sha256=host.SHA,tables=tables,records=[row],
                 controls=controls,bodies_sha256=vt.digest(code))
    return {"bodies.bin":code,"records.json":proof,"local.json":dict(inputs=inputs,builds=builds)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir",type=Path,required=True)
    parser.add_argument("--output-dir",type=Path)
    parser.add_argument("--strict-local",action="store_true")
    args = parser.parse_args()
    for name, content in inspect(args.target_dir).items():
        if not isinstance(content,bytes):
            content = (json.dumps(content,sort_keys=True,separators=(",",":"))+"\n").encode()
        if args.output_dir:
            args.output_dir.mkdir(parents=True,exist_ok=True)
            (args.output_dir/name).write_bytes(content)
        elif name == "local.json":
            original = host.pinned(HERE/name,"ab538fc421ce365702a5fb090601e28e6e1680a58468a2855ce60f54733d450a")
            if args.strict_local:
                assert original == content
        else:
            assert (HERE/name).read_bytes() == content
        print(name,vt.digest(content))


if __name__ == "__main__":
    main()
