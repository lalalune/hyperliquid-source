"""Static #115 writeback projection. Run from repository root after make fde-index."""
from pathlib import Path
from hashlib import sha256
from subprocess import check_output, run
from struct import pack, unpack_from
from tempfile import TemporaryDirectory
from itertools import product
import sys
import capstone

elf = Path("artifacts/node/115/hl-node").read_bytes()
digest = sha256(elf).hexdigest()
assert __debug__ and digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-012 #3921 #115", digest, sys.version.split()[0], capstone.__version__)
print(check_output(["rustc", "-V"], text=True).strip())
index = Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines()
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
ops = {}
for start, end, slices in [
    (0x2969e50,0x296a38d,[(0x2969e64,0x2969f32),(0x2969faa,0x2969ff0),
                          (0x296a032,0x296a11b),(0x296a21b,0x296a291)]),
    (0x29cd450,0x29cddb8,[(0x29cd466,0x29cd46c),(0x29cd4c4,0x29cd4cf)]),
    (0x2a5d0f0,0x2a5d696,[(0x2a5d109,0x2a5d124),(0x2a5d2bf,0x2a5d33c)]),
    (0x24a5e80,0x24a619c,[(0x24a5e8d,0x24a5e99),(0x24a5edf,0x24a5f0d),
                          (0x24a6015,0x24a6047),(0x24a60f1,0x24a6128)])]:
    row, = [x for x in index if x.startswith(f"{start:#x}\t{end:#x}\t")]
    print(row)
    for ins in md.disasm(elf[start-4096:end-4096],start):
        ops[ins.address] = ins
        if any(lo <= ins.address < hi for lo,hi in slices):
            print(hex(ins.address),ins.bytes.hex(),ins.mnemonic,ins.op_str or "-")
    assert ins.address+ins.size == end
for site,target in [(0x296a0bc,0x29cd450),(0x29cd4ca,0x2a5d0f0),(0x2a5d328,0x24a5e80)]:
    assert ops[site].mnemonic=="call" and ops[site].operands[0].imm==target
table = 0x2969e72 + ops[0x2969e6b].disp
resume = table + unpack_from("<i",elf,table+4*ops[0x2969fc5].operands[1].imm)[0]
print("dispatch",hex(table),elf[table:table+16].hex(),"pending resume",hex(resume))
assert resume==0x2969faa
base = ops[0x2a5d323].disp
count, date, ns, role, tail = [ops[a].disp-base for a in
    (0x2a5d314,0x2a5d2ef,0x2a5d2e8,0x2a5d2df,0x2a5d2d5)]
miss = ops[0x2969f1a].operands[-1].imm
assert miss == ops[0x2969fba].operands[-1].imm == 5
assert role == ops[0x2969f1a].disp-ops[0x2969f06].disp
assert (count,date,ns,role,tail)==(0,8,16,20,33)
assert ops[0x2a5d309].mnemonic == "cmovne"
maximum = ops[0x2a5d302].operands[1].imm % (1<<64)
threshold = ops[0x296a236].operands[1].imm
inputs, expected = bytearray(), bytearray()
hits = 0
for tag,n,second,fraction,new in product(range(miss+1),[0,59,60,61,maximum-1,maximum],
                                         [3599,3600,3601,3720],[41,42,43],range(miss)):
    key = bytes(range(20))
    old = bytes([tag])+bytes(range(20,40))
    fresh = bytes([new])+bytes(range(40,60))
    raw = pack("<QiII",n,0x14,second,fraction)+old
    inputs.extend(key+raw+fresh)
    if tag!=miss and n>=threshold and (second,fraction)>(3600,42):
        expected.extend(bytes([0])+old+bytes(61))
        hits += 1
        continue
    carried = n if tag!=miss and second>=3600 else 0
    record = bytearray(41)
    record[count:count+8] = pack("<Q",(carried+1) % (1<<64) or maximum)
    record[date:date+8] = pack("<iI",0x14,3720)
    record[ns:ns+4] = pack("<I",42)
    record[role:role+16] = fresh[:16]
    record[tail:tail+8] = fresh[13:]
    expected.extend(bytes([3])+fresh+key+record)
print("rows",len(inputs)//82,"reuse",hits,"writes",len(inputs)//82-hits)
src = Path("src/info-api/src/role_cache.rs").read_text(encoding="utf-8")
driver = Path(__file__).with_name("check.rs").read_text(encoding="utf-8")
with TemporaryDirectory() as tmp:
    path = Path(tmp)
    (path/"check.rs").write_text(driver.replace("../../../../src/info-api/src/", ""), encoding="utf-8")
    for before,after in [("", ""),("record[20] == 5","record[20] == 4"),
                         ("count.saturating_add","count.wrapping_add"),
                         ("&self.role);","&[0; 21]);")]:
        assert not before or src.count(before)==1
        (path/"role_cache.rs").write_text(src.replace(before,after), encoding="utf-8")
        run(["rustc","--edition=2021","-O",path/"check.rs","-o",path/"probe"],check=True)
        result = check_output([path/"probe"],input=inputs)
        assert len(result)==len(expected)
        errors = sum(result[i:i+83]!=expected[i:i+83] for i in range(0,len(expected),83))
        print(after or "original", "mismatches",errors,sha256(result).hexdigest())
        assert bool(errors)==bool(before)
