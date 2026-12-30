"""RE-012 grouped caller. Reuse the sibling linear scan oracle."""
import sys
from collections import Counter
from itertools import product
from pathlib import Path
from struct import pack, unpack_from

here = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(here.parent/"grouped-flat"))
from check import S, bits, compare, deps, elf, oracle, records, sat, src, table, unit
import capstone as cs

print("capstone", cs.__version__)
records([(0x2c7fd80,0x2c80666),(0x2f063f0,0x2f06b22),(0x3c43150,0x3c432f4)],
        [(0x64e7f28,0x2f063f0),(0x64e6dc0,0x3c43150)],
        [(0x2371089,0x237108e),(0x23712df,0x23712e4),
         (0x2c7fe57,0x2c7ff0e),(0x2c80078,0x2c8014b),(0x2c8014f,0x2c8018c),
         (0x2c801f6,0x2c8026b),(0x2c803fd,0x2c80413),
         (0x2f063f0,0x2f06444),(0x2f065d1,0x2f065f3)])
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
a,b = 0x2c7fd80,0x2c80666
ins = {i.address:i for i in md.disasm(elf[a-4096:b-4096],a)}
saved = (here.parent/"owner.capstone.tsv").read_text(encoding="utf-8").splitlines()
for i,line in zip(ins.values(),saved,strict=True):
    assert line.split()[:2] == [f"{i.address:x}",i.bytes.hex()]
assert len(ins) == 486
threshold = ins[0x2c8014f].operands[1].imm
print("validated instructions",len(ins),"upper comparison",threshold)
scales = table(0x5f1880,256)
prices = table(0x5ed748,7)


def expected(buf,key,m,k,g,length,rows):
    def get(pc,fmt):
        return unpack_from("<"+fmt,buf,ins[pc].operands[-1].mem.disp)
    q, = get(0x2c7fd94,"q")
    if not q:
        return "empty"
    group = (key*ins[0x2c7fe22].operands[1].imm)>>75
    if group >= 2:
        return "Selection(GroupBounds)"
    if key-group*10000 >= 2:
        return "Selection(MarkBounds)"
    held = m*q
    if m >= S or not -S <= held < S:
        return "Numeric(Prefix(MarkOrProductBoundary))"
    e, = get(0x2c7fe1e,"Q")
    if e >= S:
        return "Numeric(Prefix(EntrySignBoundary))"
    price = "None"
    if e >= abs(q):
        if g != group or length < 2:
            return "Asset(EntryAsset)"
        if k >= 7:
            return "Asset(EntryDecimals)"
        price = f"Some({bits(float(e//abs(q))/prices[6-k])})"
    divisor, = get(0x2c7fdf3,"I")
    if not divisor:
        return "Numeric(ZeroDivisor)"
    tier, = get(0x2c801f6,"I")
    if tier > 50:
        return "Tier(MissingMetadata)"
    tag, = get(0x2c7fdef,"I")
    candidate = oracle(q,m,0 if tag else -700000,500000,k,g,length,rows)
    if candidate != "miss" and not candidate.isdigit():
        return f"Scan({candidate})"
    result = "None" if candidate == "miss" else f"Some({candidate})"
    end = [r for r in rows if abs(held)>threshold or r[0]<=abs(held)][-1][2]
    adj, = get(0x2c7fdfc,"q")
    x, = get(0x2c7fe05,"q")
    y,z = get(0x2c7fe11,"qq")
    pnl = held-(e if q>0 else -e) if e else 0
    margin = max(0,sat(held+adj)) if tag==1 else abs(held)//divisor
    values = [adj/unit,q/scales[k],abs(held)/unit,pnl/unit,
              sat(pnl*divisor)/float(e) if e else 0.,margin/unit,x/unit,y/unit,z/unit]
    words = [price]+[f"Some({v})" for v in [tag,divisor,*map(bits,values)]]
    return result+" ["+", ".join(words)+f"] [65, 0, 90] {k} {end}"


inputs, outputs = [], []
for (q,m,e), (tag,d), (key,k,g,length), tier, head, rows in product(
        [(0,1,0),(2,400000,0),(-3,400000,1),(2,400000,3),(-S,1,0),
         (1,S-1,1),(1,S-2,0),(2,S-1,1),(2,2,S)],
        [(0,3),(1,7),(2,0),(2,1)],
        [(10001,0,1,2),(10001,7,1,2),(10001,6,1,2),(10001,255,1,2),
         (10001,0,0,1),(10001,0,1,1),(10002,0,1,2),(20001,0,1,2)],
        [49,50,51],[0,3],
        [[],[(0,0,0)],[(0,-1,2)],[(0,0,1)],[(0,1,1),(800000,0,3),(2*S-1,0,79)],
         [(0,0,2),(800000,0,0)],[(0,0,2),(900000,5,4),(1200000,1,5)]]):
    buf = pack("<IIqqqqqQI",tag,d,17,q,2**53+3,-19,S-1,e,tier)
    slots = [(0,0,0)]*4
    for i,r in enumerate(rows):
        slots[(head+i)%4] = r
    fields = [key,m,k,g,length,head,len(rows)]+[v%(2*S) for r in slots for v in r]
    inputs.append(buf.hex()+" "+" ".join(map(str,fields))+"\n")
    outputs.append(expected(buf,key,m,k,g,length,rows))
print(Counter(x.split()[0].split("(")[0] if " " in x else x for x in outputs))
print("unbounded tail",sum(x.endswith(" 79") for x in outputs))
print(next(x for x in outputs if x.endswith(" 79")))
deps.update(tier_search=src/"tier_search.rs",
            node115_margin_tree_range=Path("src/node115-margin-tree-range/lib.rs"),
            tier=src/"tier.rs",tier_binding=src/"tier_binding.rs",
            node115_position_integer=src/"lib.rs",margin=src/"margin.rs",
            ratio=src/"ratio.rs",numeric=src/"numeric.rs",direct=src/"direct.rs",
            grouped_scan=src/"grouped_scan.rs")
compare(here,src/"grouped.rs",deps,inputs,outputs,[
    ("tag_zero_word,", "tag_zero_word: 0,"),
    ("56..60","52..56"), ("head as usize","0"), ("len as usize","0"),
    ("helper,","0,"), ("candidate,","candidate: None,"),
    ("assets.entry_decimals(&selected).map_err(Stop::Asset)?;",""),
    ("range,","range: range.min(50),"), ("signed(8)","signed(24)")])
