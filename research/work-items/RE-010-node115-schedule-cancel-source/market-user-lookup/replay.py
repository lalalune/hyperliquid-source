"""From repository root, pass two independently compiled Rust object paths."""
import hashlib
import runpy
import sys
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
start, end = 0x24c6ea0, 0x24c7067
for lo, hi, stop in [(0x23e33b0, 0x23e3674, 0x23e3526),
                     (0x23e3680, 0x23e3b31, 0x23e381f), (start, end, end)]:
    assert [r["end"] for r in records if r["start"] == lo] == [hi]
    print("FDE", hex(lo), hex(hi), "through exclusive", hex(stop))
    body = image.get(lo, stop-lo)
    ins = list(decoder.disasm(body, lo))
    assert sum(i.size for i in ins) == len(body)
    for i in ins:
        print(f"{i.address:x} {i.bytes.hex():<22} {i.mnemonic} {i.op_str}".rstrip())
    if lo != start:
        calls = [i for i in ins if i.mnemonic == "call"]
        cmp, search = calls[:2]
        assert cmp.address + cmp.size + int.from_bytes(cmp.bytes[2:], 'little', signed=True) == 0x64dfb50
        assert search.op_str == hex(start)
        exit_va = 0x23e3628 if lo == 0x23e33b0 else 0x23e3ae8
        post = ins[ins.index(search)+1:][:13]
        assert [(i.mnemonic + " " + i.op_str) for i in post] == [
            "test al, 1", f"jne {exit_va:#x}", "cmp rdx, qword ptr [r13 + 0x100]",
            f"jae {exit_va:#x}", "add rdx, qword ptr [r13 + 0xf8]", "xor eax, eax",
            "cmp rdx, r14", "cmovae rax, r14", "sub rdx, rax",
            "mov rax, qword ptr [r13 + 0xf0]", "imul rcx, rdx, 0x70",
            "lea r14, [rax + rcx]", "add r14, 0x18",
        ]
        assert next(decoder.disasm(search.bytes[:-1]+b'\xff', search.address)).op_str != hex(start)
        print("reject redirected E8", hex(search.address))
with path.open("rb") as stream:
    elf = ELFFile(stream)
    rela = elf.get_section_by_name(".rela.dyn")
    slot, = [r for r in rela.iter_relocations() if r["r_offset"] == 0x64dfb50]
    name = elf.get_section(rela["sh_link"]).get_symbol(slot["r_info_sym"]).name
    assert slot["r_info_type"] == 6 and name == "memcmp"
    print("GLOB_DAT", hex(slot["r_offset"]), name)

def extract(path):
    with open(path, "rb") as stream:
        elf = ELFFile(stream)
        symbols = elf.get_section_by_name(".symtab")
        sym, = [s for s in symbols.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"
                and "search" in s.name and s["st_size"] == end-start]
        section = sym["st_shndx"]
        assert sym["st_value"] == 0
        source = elf.get_section(section).data()
        assert len(source) == len(body)
        rel, = [s for s in elf.iter_sections() if s["sh_type"] == "SHT_RELA" and s["sh_info"] == section]
        offsets = []
        for r in rel.iter_relocations():
            assert symbols.get_symbol(r["r_info_sym"]).name == "memcmp"
            assert (r["r_info_type"], r["r_addend"]) == (9, -4)
            offsets.append(r["r_offset"])
        return source, offsets

assert len(sys.argv) == 3
source, offsets = extract(sys.argv[1])
assert (source, offsets) == extract(sys.argv[2])
assert offsets == [68, 224, 266, 365, 408]
print("two builds", sha(source), source.hex())
print("target", sha(body))
mask = {i+j for i in offsets for j in range(4)}
def qualified(target):
    for i in offsets:
        if target[i-2:i] != b'\xff\x15' or start+i+4+int.from_bytes(target[i:i+4], 'little', signed=True) != 0x64dfb50:
            return False
    return all(a == b or i in mask for i,(a,b) in enumerate(zip(source,target,strict=True)))
diff = [i for i,(a,b) in enumerate(zip(source,body)) if a != b]
print("raw differences", diff, "equal", len(body)-len(diff), "of", len(body))
assert qualified(body)
for i in [0, *offsets]:
    assert not qualified(body[:i]+bytes([body[i]^1])+body[i+1:])
    print("rejected bit flip", i)
