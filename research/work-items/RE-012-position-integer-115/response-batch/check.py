"""Target-backed flat position collection with both producer contexts."""
from collections import Counter
from itertools import product
from pathlib import Path
from struct import pack, unpack_from
import sys
import capstone as cs

here = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(here.parent/"grouped-flat"))
from check import bits, compare, deps, elf, oracle, records, src, unit

print("capstone", cs.__version__)
extents = [(0x2370ff0,0x23714de),(0x231e050,0x231e0de),(0x2c7fd80,0x2c80666)]
records(extents, [], extents[:2]+[(0x2c7fd91,0x2c7fdd2),(0x2c803d9,0x2c8041e),
                                (0x2c8047b,0x2c804b9)])
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
code = {}
for a,b in extents:
    body = list(md.disasm(elf[a-4096:b-4096],a))
    assert body[-1].address+body[-1].size == b
    print(hex(a), b-a, len(body))
    code.update((ins.address,ins) for ins in body)


def imm(pc):
    return code[pc].operands[-1].imm


def disp(pc):
    return code[pc].operands[-1].mem.disp


assert imm(0x2371089)==imm(0x23712df)==0x2c7fd80
assert imm(0x23713a9)==0x231e050
stride = disp(0x237105d)
prefix = disp(0x2371064)
assert stride == disp(0x23712a5) == 72 and prefix == disp(0x23712ae) == 8
assert imm(0x2371096)==imm(0x23712ec)==imm(0x2c7fdbd)==2
initial = imm(0x2371151)//imm(0x237139e)
assert initial==imm(0x23711d4)==4
print("input",stride,"position",prefix,"initial",initial,"output",imm(0x237139e))


def expected(kind, data):
    results = []
    view = "Direct" if kind=="D" else "Grouped"
    for offset in range(0,len(data),stride):
        def get(pc,fmt):
            return unpack_from("<"+fmt,data,offset+prefix+disp(pc))[0]
        q = get(0x2c7fd94,"q")
        if q==0:
            continue
        idx = unpack_from("<Q",data,offset)[0]-10000
        if idx>=2:
            return view+"(Selection(MarkBounds))"
        tag = get(0x2c7fdef,"I")
        d = get(0x2c7fdf3,"I")
        if not d:
            return view+"(Numeric(ZeroDivisor))"
        if get(0x2c801f6,"I")>=50:
            return view+"(Tier(MissingMetadata))"
        adj = get(0x2c7fdfc,"q")
        candidate = "miss" if kind=="D" else oracle(
            q,[400000,600000][idx],0 if tag else -700000,[500000,250000][idx],
            0,1,2,[(0,0,3)])
        results.append(":".join(map(str,[65+idx,tag,d,bits(adj/unit),bits(float(q)),3,
                                        0 if candidate=="miss" else candidate])))
    n = len(results)
    cap = max(initial, 1<<(n-1).bit_length()) if n else 0
    return " ".join([str(cap)]+results)


inputs, outputs = [], []
for kind,n,mode in product("DG",[0,1,2,4,5,8,9,16,17,33],range(7)):
    rows = []
    for i in range(n):
        empty = mode==1 or (mode==2 and i%3!=2) or (mode==3 and i%2==1)
        invalid = i==n//2
        key = 10000+(i%2)
        if empty or (mode==4 and invalid):
            key = 10002
        q = 0 if empty else (2 if i%3 else -3)
        d = 0 if empty or (mode==5 and invalid) or (mode==4 and i>n//2) else i+1
        tier = 51 if empty or (mode==6 and invalid) else 49
        rows.append(pack("<QIIqqqqqQII",key,i%3,d,i-9,q,91,-2,33,0,tier,0xdeadbeef))
    result = expected(kind,b"".join(rows))
    for split in range(n+1):
        inputs.append(f"{kind} {split} "+" ".join(r.hex() for r in rows)+"\n")
        outputs.append(result)
print(Counter(x.split()[0] for x in outputs))
print(next(x for x in outputs if x.startswith("8 ")))
deps.update(tier_search=src/"tier_search.rs",
            node115_margin_tree_range=Path("src/node115-margin-tree-range/lib.rs"),
            tier=src/"tier.rs",tier_binding=src/"tier_binding.rs",
            node115_position_integer=src/"lib.rs",margin=src/"margin.rs",
            ratio=src/"ratio.rs",numeric=src/"numeric.rs",direct=src/"direct.rs",
            grouped_scan=src/"grouped_scan.rs",grouped=src/"grouped.rs")
compare(here,src/"response_batch.rs",deps,inputs,outputs,[
    ("spans.into_iter()", "spans.into_iter().rev()"),
    ("spans.into_iter()", "spans.into_iter().take(1)"),
    ("row[..8]","row[8..16]"), ("row[8..68]","row[12..72]"),
    ("capacity: 0","capacity: 4"),(".max(4)",".max(2)"),
    ("batch.capacity * 2","batch.capacity * 3"),
    ("zero, helper, assets","0, helper, assets"),
    ("batch.rows.push(response)","batch.rows.insert(0,response)")])
