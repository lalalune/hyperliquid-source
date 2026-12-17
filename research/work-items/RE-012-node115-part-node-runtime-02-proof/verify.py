"""Run from repository root after build.sh. Reads only, except for --record."""
import hashlib
import struct
import subprocess
import sys
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("Assertions must be enabled")
packet = Path(__file__).resolve().parent
target = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
sha = lambda b: hashlib.sha256(b).hexdigest()
assert sha(target.read_bytes()) == digest
print("RE-012 #3927 #115", digest, "capstone", cs.__version__, "elftools", elftools.__version__)
for cmd in [["rustc","+1.95.0","--version"], ["readelf","--version"]]:
    print(subprocess.check_output(cmd,text=True).splitlines()[0])
for path in ["src/node115-base/src/l1_map.rs", "src/node-runtime/src/aux/steps.rs", "src/node-runtime/Cargo.lock"]:
    print(path, sha(Path(path).read_bytes()))
elf = ELFFile(target.open("rb"))
def read(va,n):
    off, = elf.address_offsets(va,n)
    elf.stream.seek(off)
    return elf.stream.read(n)

entry, vec, search = 0x4dc46c0, 0x5b9ed90, 0x57f6ed0
tree, dying = 0x51652e0, 0x51dcbd0
sizes = {entry:1448, vec:662, search:325, tree:386, dying:938,
         0x5b298d0:2129, 0x5b2a130:2353, 0x4dc2420:1448,
         0x5963a10:142, 0x5252da0:137, 0x5b128a0:124}
frames = subprocess.check_output(["readelf","-wf",target],text=True)
md = cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
md.detail = True
ins = {}
for va,n in sizes.items():
    assert f"pc={va:016x}..{va+n:016x}" in frames
    if va not in (entry,vec,search,0x5b298d0,0x5b2a130):
        continue
    listing = {i.address:i for i in md.disasm(read(va,n),va)}
    assert sum(i.size for i in listing.values()) == n
    edges = [i.operands[0].imm for i in listing.values()
             if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM]
    assert set(edges) <= listing.keys()
    print(f"FDE {va:#x}..{va+n:#x} instructions={len(listing)} direct_branches={len(edges)}")
    ins.update(listing)
for addr in [0x5b29b82,0x5b29b85,0x5b29b93,0x5b29b9b,0x5b29ba3,0x5b29b0b,0x5b29b0f,
             0x5b2a3e2,0x5b2a3e5,0x5b2a3f3,0x5b2a36f,0x4dc4784,0x4dc46ed,0x4dc46f1,0x4dc46f9,
             0x4dc48a9,0x4dc48b1,0x4dc48b7,0x4dc48bc,0x4dc48fa]:
    i = ins[addr]
    print(hex(addr),i.bytes.hex(),i.mnemonic,i.op_str)
for pc,dst in [(0x5b29b93,entry),(0x5b2a3f3,0x4dc2420),(0x5b29b9b,0x4da50b0)]:
    assert ins[pc].mnemonic == "call" and ins[pc].operands[0].imm == dst
slots = {0x64df480:0x6355830,0x64df498:0x141e264,0x64df4a0:0x635de30,0x64df4c0:0x1680cab}
for r in elf.get_section_by_name(".rela.dyn").iter_relocations():
    if r["r_offset"] in slots:
        assert r["r_info_type"] == 8 and r["r_addend"] == slots.pop(r["r_offset"])
        print("RELATIVE",hex(r["r_offset"]),hex(r["r_addend"]))
assert not slots
assert read(0x63f0a50,6) == bytes.fromhex("ff2522d70f00")
plt = elf.get_section_by_name(".rela.plt")
assert any(r["r_offset"]==0x64ee178 and r["r_info_type"]==7 and
           elf.get_section(plt["sh_link"]).get_symbol(r["r_info_sym"]).name=="_Unwind_Resume"
           for r in plt.iter_relocations())
bindings = {"SpecFromIter":vec, "dying_next":dying, "_rjem_sdallocx":0x64df4a0,
            "binary_search_by":search, "BTreeMap":tree, "_Unwind_Resume":0x63f0a50,
            "handle_error":0x64df498, "_rjem_malloc":0x64df480,
            "do_reserve_and_handle":0x5963a10, "4drop17":0x5252da0,
            "panic_in_cleanup":0x64df4c0, "drop_in_place":0x5b128a0}
objects = {}
for path in sorted(Path(Path("work/p02-last-build").read_text().strip()).glob("numeric.numeric*.rcgu.o")):
    obj = ELFFile(path.open("rb"))
    for sym in obj.get_section_by_name(".symtab").iter_symbols():
        if sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"]:
            sec = obj.get_section(sym["st_shndx"])
            if sym["st_value"] == 0 and sym["st_size"] == sec.data_size:
                objects[sym.name] = (obj,sec)
def extract(name):
    obj,sec = objects[name]
    rel = obj.get_section_by_name(".rela"+sec.name)
    rows = []
    if rel:
        for r in rel.iter_relocations():
            assert r["r_addend"]==-4 and r["r_info_type"] in (2,4,9)
            symbol = obj.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"]).name
            rows.append((r["r_offset"],r["r_info_type"],symbol))
    return sec.data(), sorted(rows)

root, = [s for s in objects if "L1Map" in s and "5entry" in s]
assert any(s==root for _,_,s in extract("append_numeric")[1])
queue = {entry:root}
for va,count in [(entry,14),(vec,16),(search,0)]:
    body,rels = extract(queue[va])
    native = read(va,sizes[va])
    assert len(body)==len(native) and len(rels)==count
    linked = bytearray(body)
    print(hex(va),queue[va],sha(body),sha(native))
    for off,kind,symbol in rels:
        key, = [k for k in bindings if k in symbol]
        dest = bindings[key]
        assert kind == (9 if dest >= 0x64df000 else 4)
        assert body[off:off+4]==bytes(4)
        if kind==4:
            assert body[off-1]==0xe8
            if dest!=0x63f0a50:
                assert queue.setdefault(dest,symbol)==symbol
        else:
            assert any(pc in ins and ins[pc].disp_offset==va+off-pc and
                       ins[pc].disp_size==4 and ins[pc].op_str.find("rip")>=0
                       for pc in range(va+off-4,va+off))
        struct.pack_into("<i",linked,off,dest-va-off-4)
        print(f"+{off:04x} type={kind} {key} -> {dest:#x}")
    assert linked==native
    print("raw_equal",sum(a==b for a,b in zip(body,native)),"of",len(body),
          "unmasked_equal",len(body)-4*count,"bound_equal",len(linked))
    if va!=search:
        out = packet/f"{va:x}.hex"
        if sys.argv[1:]==["--record"]:
            out.write_text(body.hex()+"\n")
        assert bytes.fromhex(out.read_text())==body
    if va==entry:
        for pc,value in [(0x4dc48bb,b'\x3e'),(0x4dc4785,struct.pack("<i",0x5b908b0-0x4dc4789))]:
            corrupt=bytearray(native)
            corrupt[pc-va:pc-va+len(value)]=value
            assert linked!=corrupt
            print("rejected",hex(pc),value.hex())
for va in [tree,dying]:
    body,rel = extract(queue[va])
    mask = {off+j for off,_,_ in rel for j in range(4)}
    mismatches = sum(a!=b and j not in mask for j,(a,b) in enumerate(zip(body,read(va,sizes[va]))))
    print("MISS",hex(va),"built",len(body),"target",sizes[va],"unmasked differences over overlap",mismatches)
