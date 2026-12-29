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
old = Path("research/work-items/RE-002-node115-harness-rematch-05")
census = json.loads((old / "census.json").read_text(encoding="utf-8"))
assert census["target_sha256"] == digest

def extract(folder):
    result = {}
    for obj in sorted(Path(folder).glob("main.probe*.o")):
        with obj.open("rb") as stream:
            elf = ELFFile(stream)
            table = elf.get_section_by_name(".symtab")
            for sym in table.iter_symbols():
                size = sym["st_size"]
                if size not in (730, 112, 568) or sym["st_info"]["type"] != "STT_FUNC":
                    continue
                sec = elf.get_section(sym["st_shndx"])
                assert size == len(sec.data()) and sym["st_value"] == 0 and size not in result
                fields = []
                for r in elf.get_section_by_name(".rela"+sec.name).iter_relocations():
                    ref = table.get_symbol(r["r_info_sym"])
                    name = ref.name or elf.get_section(ref["st_shndx"]).name
                    fields.append((r["r_offset"], r["r_info_type"], r["r_addend"], name))
                    if size == 730 and r["r_offset"] == 716:
                        loc = elf.get_section(ref["st_shndx"])
                        rel, = elf.get_section_by_name(".rela"+loc.name).iter_relocations()
                        assert (rel["r_offset"], rel["r_info_type"], rel["r_addend"]) == (0,1,0)
                        file = table.get_symbol(rel["r_info_sym"])
                        assert file["st_value"] == ref["st_value"] == 0
                        result["location"] = loc.data(), elf.get_section(file["st_shndx"]).data()
                result[size] = sym.name, sec.data(), fields
    return result

one, two = sys.argv[1:]
assert Path(one).resolve() != Path(two).resolve()
compiled = extract(one)
assert compiled == extract(two)
slots = {0x64df4a0:0x635de30, 0x64df4c0:0x1680cab, 0x64df830:0x1680c10, 0x642fba8:0x43a956}
with path.open("rb") as stream:
    rela = ELFFile(stream).get_section_by_name(".rela.dyn")
    actual = {r["r_offset"]: r["r_addend"] for r in rela.iter_relocations()
              if r["r_info_type"] == 8 and r["r_offset"] in slots}
    assert actual == slots
    for va, dest in slots.items():
        print("RELATIVE",hex(va),hex(dest))
loc, filename = compiled["location"]
assert loc == image.get(0x642fba8,24) and filename == image.get(0x43a956,95) + bytes(1)
print("location",loc.hex(),filename[:95].decode())
print("Additional",len(compiled[568][1]),sha(compiled[568][1]))
print("two builds agree")

def compare(va, size, spec):
    assert ends[va] == va+size
    name, source, fields = compiled[size]
    target = image.get(va,size)
    print("FDE",hex(va),hex(ends[va]),name)
    print("target",sha(target),target.hex())
    print("source",sha(source),source.hex())
    raw = [i for i in range(size) if source[i]!=target[i]]
    print("raw differences",raw)
    placed = bytearray(source)
    assert len(spec) == len(fields)
    for (offset, kind, addend, label), (pos, typ, fragment, dest) in zip(fields,spec,strict=True):
        assert (offset,kind,addend)==(pos,typ,-4) and fragment in label
        assert source[pos:pos+4] == bytes(4)
        value = dest+addend-(va+pos)
        assert struct.unpack_from("<i",target,pos)[0] == value
        struct.pack_into("<i",placed,pos,value)
        print("RELA",pos,typ,addend,label,hex(dest))
    print("placed",sha(placed))
    def agrees(body):
        if size == 112:
            return body == target
        # Check both exact schedules. No byte masking or instruction patching.
        start = 0
        for off in (67,428):
            if body[start:off] != target[start:off]:
                return False
            def ops(buf):
                return [(i.mnemonic,i.op_str) for i in decoder.disasm(buf[off:off+8],va+off)]
            pair = [("mov","eax, 0"),("mov","rdi, rbx")]
            if ops(body)!=pair or ops(target)!=pair[::-1]:
                return False
            start = off+8
        return body[start:] == target[start:]
    assert agrees(placed)
    for offset in range(size):
        bad = placed.copy()
        bad[offset] ^= 1
        assert not agrees(bad), offset
    print("metrics",json.dumps(dict(size=size,raw_equal=size-len(raw),
          placed_equal=sum(a==b for a,b in zip(placed,target)),flips_rejected=size)))
    for i in decoder.disasm(target,va):
        print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())

for caller,va,tail in [(0x23e3623,0x243a250,0x242dfc0),(0x23e3ae3,0x243a2c0,0x242e150)]:
    assert image.get(caller,5) == b'\xe8'+struct.pack('<i',va-caller-5)
    prior, = [r for r in census["records"] if r["start"]==va]
    assert prior["references"][0][0]=="!" and prior["references"][0][2]==0x24722c0
    print("prior",prior["references"][0],"caller",hex(caller))
    assert prior["source_body_sha256"] == sha(compiled[112][1])
    assert ends[tail]-tail==388
    compare(va,112,[
        (12,4,compiled[730][0],0x24722c0),
        (36,9,"sdallocx",0x64df4a0),(55,4,compiled[568][0],tail),
        (82,9,"sdallocx",0x64df4a0),(94,4,compiled[568][0],tail),
        (102,4,"_Unwind_Resume",0x63f0a50),(108,9,"panic_in_cleanup",0x64df4c0)])
compare(0x24722c0,730,[(o,9,"sdallocx",0x64df4a0) for o in [51,586,669,709]]+
        [(716,2,"anon.",0x642fba8),(722,9,"unwrap_failed",0x64df830)])

# A jump into a reordered pair would invalidate the local comparison.
start = 0x24722c0
for body in [compiled[730][1], image.get(start,730)]:
    decoded = list(decoder.disasm(body,start))
    assert sum(i.size for i in decoded) == 730
    for inst in decoded:
        if inst.mnemonic.startswith("j") and inst.op_str.startswith("0x"):
            delta = int(inst.op_str,16)-start
            assert not any(off < delta < off+8 for off in (67,428))
print("no internal direct jump enters either pair")
for addr in (0x242dfc0,0x242e150):
    print("extent mismatch",hex(addr),ends[addr]-addr,sha(image.get(addr,388)),
          len(compiled[568][1]),sha(compiled[568][1]))
