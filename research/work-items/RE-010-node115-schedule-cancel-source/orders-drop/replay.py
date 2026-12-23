import hashlib
import runpy
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile

sha = lambda data: hashlib.sha256(data).hexdigest()
path = Path("artifacts/node/115/hl-node")
data = path.read_bytes()
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
assert sha(data) == digest and capstone.__version__ == "5.0.7"
print("RE-010 Linux x86-64 #115", digest)
support = runpy.run_path("research/work-items/RE-001-node115-registry-row-labels/verify.py")
image = support["Image"](data)
_, records = support["eh_frame_records"](data, image.sections)
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
ends={r["start"]:r["end"] for r in records}
import json
import struct
import sys

allocator = Path("research/work-items/RE-002-node115-alloc-ring-row-units/probe.rs")
assert sha(allocator.read_bytes()) == "9879ccc0843c92f14c70a5e36120df7ff648f2561c632046daeafa2abc3eb938"
live = Path("src/action-dispatch/src/accounts/cancellation_inputs.rs").read_bytes()
retain = Path(__file__).with_name("retain.rs").read_bytes()
print("inputs",sha(live),sha(retain))

def read_build(directory):
    root = Path(directory)
    assert (root/"probe.rs").read_bytes() == live + retain
    result = {}
    for obj in sorted(root.glob("main.probe*.o")):
        with obj.open("rb") as f:
            elf = ELFFile(f)
            table = elf.get_section_by_name(".symtab")
            for sym in table.iter_symbols():
                if sym["st_info"]["type"] != "STT_FUNC" or sym["st_size"] not in (112,533,730):
                    continue
                sec = elf.get_section(sym["st_shndx"])
                n = sym["st_size"]
                assert n == len(sec.data()) and sym["st_value"] == 0 and n not in result
                refs = []
                for rel in elf.get_section_by_name(".rela"+sec.name).iter_relocations():
                    ref = table.get_symbol(rel["r_info_sym"])
                    label = ref.name or elf.get_section(ref["st_shndx"]).name
                    refs.append((rel["r_offset"],rel["r_info_type"],rel["r_addend"],label))
                result[n] = sym.name,sec.data(),refs
    return result

a,b = sys.argv[1:]
assert Path(a).resolve() != Path(b).resolve()
build = read_build(a)
assert build == read_build(b)
name,raw,refs = build[112]
assert "probe..Orders" in name and "probe..Additional" in build[533][0]
assert "BTreeMap" in build[730][0]
assert sha(build[730][1]) == "307d96f6f555f1700981c7283fa2dd86267e4fc4e93dd2cf76fe789fbef077bb"
print("two builds agree",name,sha(raw),raw.hex())
print("index",build[730][0],sha(build[730][1]))
print("additional",build[533][0],sha(build[533][1]),len(build[533][1]))
assert image.get(0x24722ea,6).hex()=="41bf68000000"
assert ends[0x24722c0] == 0x247259a
print("index leaf 0x24722ea 41bf68000000")
with path.open("rb") as f:
    table = ELFFile(f).get_section_by_name(".rela.dyn")
    slots = {r["r_offset"]:r["r_addend"] for r in table.iter_relocations()
             if r["r_offset"] in (0x64df4a0,0x64df4c0) and r["r_info_type"] == 8}
    assert slots == {0x64df4a0:0x635de30,0x64df4c0:0x1680cab}
    for slot,value in slots.items():
        print("RELATIVE",hex(slot),hex(value))

for call,va,extra in [(0x23e3623,0x243a250,0x242dfc0),(0x23e3ae3,0x243a2c0,0x242e150)]:
    assert ends[va]==va+112 and ends[extra]==extra+388
    caller = image.get(call,5)
    assert caller == b'\xe8'+struct.pack('<i',va-call-5)
    print("caller",hex(call),caller.hex(),"FDE",hex(va),hex(ends[va]))
    body = image.get(va,112)
    print("target",sha(body),body.hex())
    print("unmatched additional",hex(extra),388,sha(image.get(extra,388)))
    placed = bytearray(raw)
    fields = [
        (12,4,build[730][0],0x24722c0),
        (36,9,"sdallocx",0x64df4a0),
        (55,4,".text."+build[533][0],extra),
        (82,9,"sdallocx",0x64df4a0),
        (94,4,".text."+build[533][0],extra),
        (102,4,"_Unwind_Resume",0x63f0a50),
        (108,9,"panic_in_cleanup",0x64df4c0)]
    for (off,kind,add,label),(pos,typ,want,dest) in zip(refs,fields,strict=True):
        assert (off,kind,add) == (pos,typ,-4) and raw[pos:pos+4]==bytes(4)
        assert (want in label if pos==108 else want==label)
        struct.pack_into("<i",placed,pos,dest+add-va-pos)
        print("RELA",pos,kind,add,label,hex(dest))
    assert placed == body
    for i in range(len(raw)):
        bad = placed.copy()
        bad[i] ^= 1
        assert bad != body
    diffs = [i for i in range(112) if raw[i]!=body[i]]
    print("unplaced differences",diffs)
    print(json.dumps(dict(va=hex(va),raw_equal=112-len(diffs),placed_equal=112,
                          size=112,flips_rejected=112,placed_sha256=sha(placed))))
    for i in decoder.disasm(body,va):
        print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
