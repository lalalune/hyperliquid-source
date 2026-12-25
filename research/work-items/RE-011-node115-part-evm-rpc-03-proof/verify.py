"""Run from the repository root. Only the independent Rust source is compiled."""
import hashlib
import io
import struct
import subprocess as sp
import tempfile
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("run with assertions enabled")
source = Path("src/node115-fee-history-reward/lib.rs")
image = Path("artifacts/node/115/hl-node").read_bytes()
sha = lambda data: hashlib.sha256(data).hexdigest()
assert sha(image) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node", sha(image), "lib.rs", sha(source.read_bytes()))
elf = ELFFile(io.BytesIO(image))
text = elf.get_section_by_name(".text")
base = text["sh_addr"]
code = text.data()
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def read(va, n):
    assert base <= va <= base + len(code) - n
    return code[va-base:va-base+n]


def one(items):
    item, = items
    return item


def frame(va):
    # FDE index supplies a locator only. Decode signed PC-relative sdata4.
    rows = Path("work/index/node-115-fde.tsv").read_text().splitlines()
    pos = int(one(r for r in rows if r.startswith(hex(va)+"\t")).split()[4], 16)
    size, back, delta, length = struct.unpack_from("<IIiI", image, pos)
    cie = pos + 4 - back
    assert image[cie+8:cie+17] == bytes.fromhex("017a5200017810011b") or (
        image[cie+8:cie+15] == b"\x01zPLR\0\x01" and image[cie+23:cie+25] == b"\x1b\x1b")
    assert pos + 8 + delta == va
    print("fde", hex(pos), hex(va), length)
    return pos, image[pos:pos+4+size], length


names = ["ipnsort", "quicksort", "small_sort_general", "median3_rec", "heapsort"]


def build():
    with tempfile.TemporaryDirectory(dir="work") as out:
        sp.run(["rustc", "+1.95.0", "--crate-name", "node115_fee_history_reward",
                "--edition=2021", "--crate-type=lib", "--emit=obj", "-Copt-level=3",
                "-Coverflow-checks=yes", "-Ccodegen-units=4", "--target=x86_64-unknown-linux-gnu",
                str(source), "--out-dir", out], check=True)
        result = {}
        for path in Path(out).glob("*.o"):
            obj = ELFFile(io.BytesIO(path.read_bytes()))
            def relocs(section):
                rel = obj.get_section_by_name(".rela"+section)
                if rel:
                    for r in rel.iter_relocations():
                        sym = obj.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"])
                        label = sym.name or obj.get_section(sym["st_shndx"]).name
                        yield r["r_offset"], r["r_info_type"], label, r["r_addend"]

            for sec in obj.iter_sections():
                if not sec.name.startswith(".text."):
                    continue
                if "block_rewards" in sec.name:
                    result["entry"] = one(r for r in relocs(sec.name) if "ipnsort" in r[2])
                for name in names:
                    if name+"17h" not in sec.name:
                        continue
                    result[name] = (sec.name, sec.data(), list(relocs(sec.name)))
                    if name == "small_sort_general":
                        table = sec.name.replace(".text.", ".gcc_except_table.")
                        result["table"] = obj.get_section_by_name(table).data()
                        eh = list(relocs(".eh_frame"))
                        start = one(r[0] for r in eh if r[2] == sec.name) - 8
                        fields = [(i-start,k,s,a) for i,k,s,a in eh if start <= i < start+84]
                        assert fields == [(8,2,sec.name,0),(17,2,table,0)]
                        result["eh"] = (obj.get_section_by_name(".eh_frame").data()[start:start+84], fields)
        return result


print(sp.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
obj = build()
assert obj == build()
print("two builds equal, block_rewards ->", obj["entry"])
assert obj["entry"][1:] == (9,obj["ipnsort"][0][6:],-4)
ip, quick, small, pivot, heap = names
# Locate each peer without reading the referring displacement.
addr = {}
for name in names:
    section, body, fields = obj[name]
    print(section, len(body), body.hex())
    print("RELA", fields)
    lo, hi = {quick:(0x140,0x465), small:(0,0x566), ip:(0,0x88),
              pivot:(0x84,221), heap:(0,303)}[name]
    anchor = body[lo:hi]
    if name == pivot:
        addr[name] = 0x4e64640  # registered sort-census-link peer
        continue
    assert code.count(anchor) == 1, name
    addr[name] = base + code.index(anchor) - lo

# Resolve dynamic references by symbol or RELATIVE addend. The registered
# panic helper is independently identified by the sysroot call-link packet.
symbols = elf.get_section_by_name(".dynsym")
dyn = list(struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()))
def slot(va):
    return one(p for p,k,a in dyn if k == 8 and a == va)


panic = 0x1686060
assert frame(panic)[2] == 29
copy = one(p for p,k,a in dyn if k & 0xffffffff == 6 and symbols.get_symbol(k>>32).name == "memcpy")
resume = one(r["r_offset"] for r in elf.get_section_by_name(".rela.plt").iter_relocations()
             if symbols.get_symbol(r["r_info_sym"]).name == "_Unwind_Resume")
plt = elf.get_section_by_name(".plt")
def rip(ins):
    assert ins.operands[0].mem.base == cs.x86.X86_REG_RIP
    return ins.address + ins.size + ins.disp


stub = one(i.address for i in md.disasm(plt.data(), plt["sh_addr"])
           if i.bytes[:2] == b"\xff\x25" and rip(i) == resume)
print("panic GOT, memcpy GOT, unwind GOT/PLT", *map(hex,[slot(panic),copy,resume,stub]))
refs = {ip:[(4,quick)], quick:[(4,small),(4,pivot),(9,heap)],
        small:[(9,"panic_on_ord_violation"),(9,"memcpy"),(4,"_Unwind_Resume")],
        pivot:[(4,pivot)]*3, heap:[]}
targets = {**addr, heap:slot(addr[heap]), "panic_on_ord_violation":slot(panic),
           "memcpy":copy, "_Unwind_Resume":stub}


def compare(name, targets):
    va = addr[name]
    _, body, fields = obj[name]
    n = frame(va)[2]
    actual = read(va,n)
    limit = len(body) if name != quick else 0x465
    assert n == (1145 if name == quick else len(body))
    diff = [i for i,(x,y) in enumerate(zip(body,actual)) if x != y]
    print(name, "raw differences", list(map(hex,diff)), "extent", len(body), n)
    cursor = 0
    for (i,k,s,a),(kind,key) in zip(fields,refs[name],strict=True):
        assert k == kind and a == -4 and body[i:i+4] == bytes(4)
        if key in names:
            assert s in (obj[key][0],obj[key][0][6:])
        else:
            assert key in s
        if i >= limit:
            continue
        assert actual[cursor:i] == body[cursor:i]
        prediction = struct.pack("<i", targets[key]+a-(va+i))
        print(hex(va+i), key, prediction.hex(), actual[i:i+4].hex())
        assert prediction == actual[i:i+4], "placement"
        cursor = i + 4
    assert body[cursor:limit] == actual[cursor:limit]
    print("verified",limit,"of",n,"target sha256",sha(actual))
    ins = {i.address:i for i in md.disasm(actual,va)}
    assert sum(i.size for i in ins.values()) == n
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP) or i.group(cs.CS_GRP_CALL):
            if i.operands[0].type == cs.x86.X86_OP_IMM and va <= i.operands[0].imm < va+n:
                assert i.operands[0].imm in ins
                if i.mnemonic != "call":
                    continue
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
    if name == quick:
        print("unmatched fallback",actual[limit:].hex())
        assert rip(ins[va+n-6]) == targets[heap]
        assert body[limit:limit+5].hex() == "488b542428"
        assert body[limit+5:-4] == actual[limit:-4]


for name in names:
    compare(name,targets)

# Bind the future's threshold and both call edges to the actual FDE.
future = 0x2a1fd20
caller = {i.address:i for i in md.disasm(read(future,frame(future)[2]),future)}
for pc in (0x2a21200,0x2a21204,0x2a2121d,0x2a21242):
    i = caller[pc]
    print(hex(pc), i.bytes.hex(), i.mnemonic, i.op_str)
assert caller[0x2a21200].op_str == "rcx, 0x15"
assert caller[0x2a21204].mnemonic == "jae" and caller[0x2a21204].operands[0].imm == 0x2a21230
assert caller[0x2a2121d].operands[0].imm == 0x26ce540 and frame(0x26ce540)[2] == 172
assert rip(caller[0x2a21242]) == slot(addr[ip])

pos, fde, size = frame(addr[small])
eh, fields = obj["eh"]
print("object FDE",eh.hex(),fields,"target",fde.hex())
assert fde[:4] == eh[:4] and fde[12:17] == eh[12:17] and fde[21:] == eh[21:]
assert fde[16] == 4
lsda = pos + 17 + struct.unpack_from("<i",fde,17)[0]
assert lsda == 0x3a7004
table = image[lsda:lsda+16]
print("LSDA",hex(lsda),table.hex(),"object",obj["table"].hex())


def check_table(data):
    assert data == obj["table"], "landing pad table"
    assert data[:4] == b"\xff\xff\x01\x0b"
    values = iter(data[4:15])
    def uleb():
        x = shift = 0
        while True:
            b = next(values)
            x |= (b & 127) << shift
            if b < 128:
                return x
            shift += 7
    first, length, pad, action, second, span, other, last = [uleb() for _ in range(8)]
    assert first == 0x564 and length == 6 and first+length == second
    assert second+span == size and action == other == last == 0
    assert pad == 0x56c and data[15] == 0
    print("cleanup",hex(addr[small]+first),"->",hex(addr[small]+pad))


check_table(table)
for label, test in [
    ("landing pad table",lambda: check_table(table[:7]+bytes([table[7]^1])+table[8:])),
    ("placement",lambda: compare(ip,{**targets,quick:addr[heap]})),
]:
    try:
        test()
    except AssertionError as error:
        assert str(error) == label
        print("rejected",label)
    else:
        raise AssertionError("corruption accepted")
print("PASS")
