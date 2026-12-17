"""Replay the flat caller first, then exercise its tree continuation."""
from pathlib import Path
from itertools import product
from collections import Counter
from struct import pack
import sys
import runpy

here = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
prior = runpy.run_path(str(here.parent/"grouped-response/check.py"))
prior["records"]([(0x2ee49a0,0x2ee54e3),(0x38b54b0,0x38b55f3),(0x3913c60,0x3913e15)],
    [(0x64e8ba8,0x38b54b0)],
    [(0x2f0642b,0x2f06475),(0x2f06591,0x2f065f3),(0x2ee4eac,0x2ee4efc),
     (0x2ee4f75,0x2ee4fa5),(0x38b5570,0x38b5598),(0x2c802b0,0x2c802c8),
     (0x3913c60,0x3913cfd)])
S = 1<<63
inputs, outputs = [], []
for height, (q,m), tag, tier, k, mode in product(
        [-1,0,1,2], [(2,399999),(2,400000),(1,800001),(-2,400000),
                     (1,0),(1,S-1),(-S,1),(1,1200000)],
        [0,1],[49,50],[0,6,255],range(8)):
    n = 6**(height+1)-1
    pivot = (n+1)//2-1
    rows = []
    for i in range(n):
        key = (i+int(mode==1) if i<pivot else 800000+(i-pivot)*100000)
        if i==n-1:
            key = 2*S-1
        off = -1 if mode==2 and i==pivot else (i*500 if mode==3 else 0)
        b = (0 if mode==4 else 7) if i==pivot else (79 if i==n-1 else 2)
        if mode==5 and i!=pivot:
            b = 0
        rows.append((key,off,b))
    raw = pack("<IIqqqqqQI",tag,3,17,q,2**53+3,-19,S-1,0,tier)
    count = n + (1 if mode==6 else -1 if mode==7 and n else 0)
    fields = [10001,m,k,1,2,max(height,0),n,count]+[v%(2*S) for r in rows for v in r]
    inputs.append(raw.hex()+" "+" ".join(map(str,fields))+"\n")
    outputs.append("Tier(InvalidSnapshot)" if count!=n else
                   prior["expected"](raw,10001,m,k,1,2,rows))
print(Counter(x.split()[0].split("(")[0] if " " in x else x for x in outputs))
for b in (7,79):
    print("range",b,sum(x.endswith(f" {b}") for x in outputs))
print(next(x for x in outputs if x.startswith("Some") and x.endswith(" 7")))
prior["compare"](here,prior["src"]/"grouped.rs",prior["deps"],inputs,outputs,[
    ("slots.reverse();",""), ("row.key.checked_sub(1)","row.key.checked_sub(2)"),
    ("let mut end = u64::MAX","let mut end = i64::MAX as u64"),
    ("slot[8..].copy_from_slice(row.value);","slot[8..].copy_from_slice(row.value); slot[32]=1;"),
    ("slots.len() as u64 != count","false"), ("slots.push(slot);","if row.node != root { slots.push(slot); }")])
