"""RE-001 #18076. Run from repository root. Only reads captured ELF data."""
from pathlib import Path
import hashlib
import json
import subprocess
import sys
import capstone as cs

sys.path.insert(0, "tools")
import node115_cli_common_settings as common

assert __debug__
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
data = Path("artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(data).hexdigest() == digest
print(digest, sys.version.split()[0], cs.__version__)
img = common.Image(data)
spec = json.loads((common.PACKET / "spec.json").read_text())
records = common.derive(img, spec)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
code = {}
for start, end in [(0x564e1a0,0x56544a9), (0x5656bf0,0x565982a),
                   (0x1630c90,0x16352c2), (0x1638840,0x1638fc3)]:
    img.fde(start, end)
    raw = img.read(start, end-start)
    print("FDE", hex(start), hex(end), hashlib.sha256(raw).hexdigest())
    for ins in md.disasm(raw, start):
        code[ins.address] = ins
    assert ins.address + ins.size == end

def show(pc):
    i = code[pc]
    print(hex(pc), i.bytes.hex(), i.mnemonic, *([i.op_str] if i.op_str else []))

def slot(i):
    if i.mnemonic == "call" and i.bytes[:2] == b"\xff\x15":
        return i.address + i.size + i.disp

for dest, sites in [(0x64ebcc8, [0x564e250, 0x564e336]),
                    (0x64e1cf0, [int(r["registration"],16) for r in records["options"]])]:
    lo, hi = ((0x564e1a0,0x56544a9) if dest == 0x64ebcc8 else (0x5656bf0,0x565982a))
    assert [pc for pc,i in code.items() if lo <= pc < hi and slot(i)==dest] == sites
    print(img.relocations[dest])
    for pc in sites:
        show(pc)

groups = {"value": [], "flag": [], "alias": [records["alias"]["name"]]}
for row in records["options"]:
    group = "value" if int(row["initialFlags"],16) & 32 else "flag"
    groups[group].append(row["longName"])
    print(group, row)
assert list(map(len,groups.values())) == [2,12,1]
print(groups)
for pc in (0x5658d67,0x5658dc6):
    show(pc)
for pc in sorted(code):
    if (0x1631ba1 <= pc < 0x1631c55 or 0x1631d21 <= pc < 0x1631df5
        or pc in (0x1631b16,0x1631c90,0x1631e47,0x1631eda,0x1631ef2,0x1631f8d)):
        show(pc)
rels = subprocess.check_output(["readelf","-rW","artifacts/node/115/hl-node"],text=True)
rows = [r for r in rels.splitlines() if r.startswith("00000000064df9f8 ")]
assert len(rows)==1 and "bcmp@GLIBC_2.2.5" in rows[0]
print(rows[0])
for pc in (0x1631bed,0x1631c4b,0x1631d8f,0x1631deb):
    assert slot(code[pc]) == 0x64df9f8
for pc,target in [(0x1631c90,0x163a070),(0x1631e47,0x162cee0),(0x1631f8d,0x1635940)]:
    print(img.writer(slot(code[pc]), target))

def check_edges(dec):
    for pc, op, target in [
        (0x1631be5,"jne",0x1631bf7),(0x1631bf5,"je",0x1631c55),
        (0x1631c53,"jne",0x1631c30),(0x1631bcc,"je",0x1631d21),
        (0x1631d87,"jne",0x1631d99),(0x1631d97,"je",0x1631df5),
        (0x1631df3,"jne",0x1631dd0),(0x1631d6c,"je",0x1631ed0)]:
        assert (dec[pc].mnemonic, dec[pc].operands[0].imm) == (op,target)
check_edges(code)
for pc in (0x1631be5,0x1631d97,0x1631df3,0x1631d6c):
    damaged = bytearray(code[pc].bytes)
    damaged[int(damaged[0]==15)] ^= 1
    try:
        check_edges({**code,pc:next(md.disasm(damaged,pc))})
    except AssertionError:
        print("rejected inverted branch",hex(pc),damaged.hex())
    else:
        raise RuntimeError("undetected branch change")

def compare(key):
    tested = []
    for group,names in groups.items():
        for name in names:
            if len(key)==len(name):
                tested.append(name)
                if key == name:
                    return group,tested
    return "miss",tested

local = "data-dir http-bind loopback-listen loopback-peers dry-run".split()
for key in local:
    assert data.count(key.encode()) == 0
    result, tested = compare(key)
    assert result == "miss"
    print(key,len(key),"ELF occurrences 0, equal-length candidates",tested,result)
for group,names in groups.items():
    for name in names:
        assert compare(name)[0]==group and compare(name[:-1]+"X")[0]=="miss"
        print(name,group,"last byte X -> miss")
print(json.dumps(dict(local_misses=len(local),positive_names=15,same_length_misses=15,
                      inverted_branches_rejected=4)))
