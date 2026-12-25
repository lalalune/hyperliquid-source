"""Static placement proof, run from checkout root with Python 3."""
from pathlib import Path
from hashlib import sha256
from struct import unpack_from, pack
from tempfile import TemporaryDirectory
from io import BytesIO
import subprocess as sp
import capstone as cs
from capstone.x86 import X86_REG_RIP
from elftools.elf.elffile import ELFFile

assert __debug__, "requires assertions"
crate = Path("src/node115-risk-serde-visitors")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
binary = Path("artifacts/node/115/hl-node")
assert sha256(binary.read_bytes()).hexdigest() == digest
print("node115", digest)
elf = ELFFile(binary.open("rb"))
print(sp.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(), cs.__version__)
with TemporaryDirectory(dir="work") as tmp:
    sp.run(["cargo", "+1.95.0", "rustc", "-q", "--locked", "--offline", "-j2",
            "--release", "--manifest-path", str(crate/"Cargo.toml"),
            "--target-dir", tmp, "--", "--emit=obj"], check=True)
    objpath, = (Path(tmp)/"release/deps").glob("*.o")
    obj = ELFFile(BytesIO(objpath.read_bytes()))
units = {
    0x3bde060: "outcome_visit_str_rmp", 0x3bde300: "outcome_visit_str_json",
    0x3bde5a0: "spot_visit_bytes_rmp", 0x3bdede0: "spot_visit_str_json",
    0x3bdf050: "spot_visit_str_rmp", 0x5b09390: "log_data_expecting",
}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ro = elf.get_section_by_name(".rodata")
pool = ro.data()
base = ro["sh_addr"]
hdr = elf.get_section_by_name(".eh_frame_hdr")
h = hdr.data()
hb = hdr["sh_addr"]
frame = elf.get_section_by_name(".eh_frame")
fb = frame["sh_addr"]
assert h[:4] == bytes.fromhex("011b033b") and hb+4+unpack_from("<i", h, 4)[0] == fb
assert len(h) == 12 + 8*unpack_from("<I", h, 8)[0]
fde = {}
for i in range(12, len(h), 8):
    key, val = unpack_from("<ii", h, i)
    fde[hb+key] = hb+val

def read(va, n):
    off, = elf.address_offsets(va, n)
    elf.stream.seek(off)
    return elf.stream.read(n)

def decode(va, data):
    ins = list(md.disasm(data, va))
    assert ins[-1].address + ins[-1].size == va + len(data)
    return ins

def peer(va):
    start, n = unpack_from("<iI", read(fde[va]+8, 8))
    assert fde[va]+8+start == va
    return decode(va, read(va, n))

def rip(ins):
    mem, = [o.mem for o in ins.operands if o.type == cs.CS_OP_MEM and o.mem.base == X86_REG_RIP]
    return ins.address + ins.size + mem.disp

def show(ins):
    return f"{ins.address:#x} {ins.mnemonic} {ins.op_str}"

def anchor(va):
    seq = peer(va)
    j = next(i for i,x in enumerate(seq) if x.mnemonic == "lea" and x.disp_size == 4 and
             any(o.type == cs.CS_OP_MEM and o.mem.base == X86_REG_RIP for o in x.operands))
    assert [x.mnemonic for x in seq[j:j+4]] == ["lea","movsxd","add","jmp"]
    print("anchor", *(show(x) for x in seq[j-2:j+4]), hex(rip(seq[j])))
    return seq[j-2:j+4]

left = anchor(0x3bdd850)
right = anchor(0x3bdf2e0)
assert left[0].mnemonic == "cmp" and left[1].mnemonic == "ja"
cursor = rip(left[2]) + 4*(1+left[0].operands[1].imm)
limit = rip(right[2])
vectors = {}
for x in peer(0x22e2ab0):
    if x.mnemonic == "pcmpeqb" and any(o.type == cs.CS_OP_MEM and o.mem.base == X86_REG_RIP for o in x.operands):
        a = rip(x)
        assert a % 16 == 0 and base <= a <= base+len(pool)-16
        vectors.setdefault(read(a,16), set()).add(a)
        print("peer", show(x), hex(a), read(a,16).hex())
assert len(vectors) == 11
dyn = elf.get_section_by_name(".rela.dyn")
names = elf.get_section(dyn["sh_link"])
got, = [r["r_offset"] for r in dyn.iter_relocations()
        if r["r_info_type"] == 6 and names.get_symbol(r["r_info_sym"]).name == "bcmp"]
print("GLOB_DAT bcmp", hex(got))

def relocs(sec):
    rs = obj.get_section_by_name(".rela"+sec.name)
    syms = obj.get_section(rs["sh_link"])
    for r in rs.iter_relocations():
        sym = syms.get_symbol(r["r_info_sym"])
        yield r["r_offset"], r["r_info_type"], r["r_addend"], sym

def section(sym):
    return obj.get_section(sym["st_shndx"])

def compare(label, expected, actual):
    if actual != expected:
        raise ValueError(label)

def corrupt(label, expected, actual, pos):
    bad = bytearray(actual)
    bad[pos] ^= 1
    try:
        compare(label, expected, bad)
    except ValueError:
        print("rejected", label, "bit0 at", hex(pos))
    else:
        raise AssertionError(label)

eh = obj.get_section_by_name(".eh_frame")
raw = eh.data()
cie = raw[:4+unpack_from("<I", raw)[0]]
compare("CIE", cie, read(fb,len(cie)))
print("CIE",hex(fb),cie.hex())
count = diff = total = unwind = cells = 0
for va, key in units.items():
    code, = [s for s in obj.iter_sections() if s.name.startswith(".text.") and key in s.name]
    body = code.data()
    print(key, hex(va), len(body), "object", body.hex())
    off, kind, add, sym = next(r for r in relocs(eh) if section(r[3]).name == code.name)
    assert (kind, add, sym["st_value"]) == (2,0,0)
    p = off-8
    size, back, zero, length = unpack_from("<IIIi", raw, p)
    assert back == p+4 and zero == 0 and length == len(body)
    record = raw[p:p+size+4]
    at = fde[va]
    # Compute linker CIE distance and PC-relative initial_location separately.
    expected = record[:4]+pack("<Ii", at+4-fb, va-(at+8))+record[12:]
    compare("FDE", expected, read(at,len(expected)))
    print("FDE",hex(at),record.hex(),"PC32",hex(off),code.name,add,"expected",expected.hex())
    if key == "spot_visit_str_json":
        corrupt("saved-register CFI",expected,read(at,len(expected)),23)
    unwind += len(record)
    ops = decode(va,body)
    starts = {x.address for x in ops}
    for x in ops:
        if x.group(cs.CS_GRP_JUMP) and x.operands[0].type == cs.CS_OP_IMM:
            assert x.operands[0].imm in starts
    fields = {}
    for pos, typ, add, sym in relocs(code):
        assert add == -4 and body[pos:pos+4] == bytes(4)
        if typ == 9:
            assert sym.name == "bcmp" and sym["st_shndx"] == "SHN_UNDEF"
            dest = got
            name = sym.name
        else:
            assert typ == 2
            sec = section(sym)
            name = sym.name or sec.name
            if sec.name.startswith(".rodata._ZN"):
                assert key in sec.name and sym["st_value"] == 0
                dest = cursor
                cursor += sec.data_size
                assert cursor <= limit and sec.data() == bytes(sec.data_size)
                vals = []
                for idx, t, a, target in relocs(sec):
                    assert t == 2 and idx == 4*len(vals) and section(target).name == code.name
                    assert target["st_value"] == 0 and va+a-idx in starts
                    vals.append(a)
                table = b"".join(pack("<i", va+a-dest-4*i) for i,a in enumerate(vals))
                assert len(table) == sec.data_size
                compare("switch",table,read(dest,len(table)))
                print("switch",hex(dest),"PC32 text offsets 0:4 addends",*vals)
                cells += len(vals)
                if key == "spot_visit_bytes_rmp":
                    corrupt("last switch cell",table,read(dest,len(table)),len(table)-4)
            elif sec.name == ".rodata.cst16":
                i = sym["st_value"]
                dest, = vectors[sec.data()[i:i+16]]
            else:
                assert sym["st_value"] == 0 and sec.name.startswith(".rodata..Lanon")
                prefix = b"struct SpotClearinghouse" if key.startswith("spot") else b"struct HumanReadableRepr"
                needle = prefix + sec.data()
                assert pool.count(needle) == 1
                dest = base+pool.index(needle)+len(prefix)
                print("literal",sec.data(),pool.count(sec.data()),"context",prefix)
        fields[pos] = pack("<i",dest+add-(va+pos))
        print(hex(pos),{2:"PC32",9:"GOTPCREL"}[typ],name,add,hex(dest),fields[pos].hex())
    # No target instruction bytes entered the field calculations.
    actual = read(va,len(body))
    decoded = decode(va,actual)
    last = 0
    for pos, word in sorted(fields.items()):
        assert pos >= last
        compare("body",body[last:pos],actual[last:pos])
        compare("field",word,actual[pos:pos+4])
        ins, = [x for x in decoded if x.address+x.disp_offset == va+pos and x.address+x.size == va+pos+4]
        print("xref",show(ins),hex(rip(ins)))
        if rip(ins) == got:
            assert ins.mnemonic == "call"
            corrupt(key+" GOT",word,actual[pos:pos+4],0)
        last = pos+4
    compare("tail",body[last:],actual[last:])
    n = sum(a != b for a,b in zip(body,actual))
    print("raw differences",n,"placed differences 0")
    count += len(fields)
    diff += n
    total += len(body)
assert cursor == limit
assert (total,diff,count,cells,unwind) == (4699,128,32,104,136)
print("text",total,"raw differences",diff,"fields",count,"switch cells",cells,"FDE bytes",unwind)
