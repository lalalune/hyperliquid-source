"""Compare Rust against retained target observations without running node code."""
import collections
import csv
import hashlib
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, "tools")
import evm_log_opcodes_115 as source

binary = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(binary.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node", digest)
index = Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines()
for a, b in [("43309e0","4330e9c"), ("43301c0","43306f9"), ("45244c0","452465e")]:
    assert any(line.startswith(f"0x{a}\t0x{b}\t") for line in index)
rel = subprocess.check_output(["readelf", "-rW", binary], text=True)
for slot, target in [(0x6486410,0x43309e0),(0x6486418,0x43301c0),(0x64e6de0,0x45244c0)]:
    row = next(x for x in rel.splitlines() if x.startswith(f"{slot:016x} "))
    assert "R_X86_64_RELATIVE" in row and int(row.split()[-1],16) == target
    print(row)

shell = source.Shell(source.Image(binary.read_bytes()), None)
codes = {"ok":0, "static-call":40, "stack-underflow":44, "value-too-big":36,
         "out-of-gas":32, "memory-out-of-gas":33}
counts = collections.Counter()
controls = {}
inputs, expected, ids = [], [], []
path = Path("research/work-items/evm-log-opcodes-115/cases.tsv")
for r in csv.DictReader(path.open(), delimiter="\t"):
    if r["function"] not in ("0x43309e0","0x43301c0") or r["result"] not in codes:
        continue
    k = int(r["case"])
    c = source.make_case(k, shell)
    n = c["n"]
    assert c["gas"] == int(r["gas_in"]) and len(c["stack"]) == int(r["stack_in"])
    assert source.HANDLERS[c["fam"]][n] == int(r["function"],16)
    args = [str(c[key]) for key in "n c30 c38 c50 c58 gas mem_words mem_cost base static".split()]
    args += [c["addr"].hex(), "x"+c["membuf"].hex()]
    args += [f"{x:064x}" for x in c["stack"]]
    status = codes[r["result"]]
    fields = [status]+[int(r[key]) for key in "gas_out stack_out words mem_cost cell_len".split()]
    fields.append(int(r["log_len"])-c["log_len"])
    want = " ".join(map(str,fields))
    if not status:
        start = c["base"]+c["offset"]
        data = c["membuf"].ljust(fields[5],b"\0")[start:start+c["length"]]
        topics = "".join(args[-2-n:-2][::-1])
        want += " "+c["addr"].hex()+topics+data.hex()
        for name, i, value in [("static",9,"1"),("gas",5,"0"),("topic",-3,"00"*32)]:
            if name not in controls and (name != "gas" or int(args[5]) > fields[1]):
                changed = args.copy()
                changed[i] = value
                controls[name] = (changed,want,k)
    counts[n,r["result"]] += 1
    inputs.append(args)
    expected.append(want)
    ids.append(k)

def run(rows):
    stream = "".join(" ".join(x)+"\n" for x in rows)
    return [x.strip() for x in subprocess.check_output([sys.argv[1]],input=stream,text=True).splitlines()]

actual = run(inputs)
assert len(actual) == len(expected) == 389, len(actual)
for k, got, want in zip(ids,actual,expected):
    assert got == want, (k, got[:120], want[:120])
for key in sorted(counts):
    print(*key, counts[key])
assert len(controls)==3
for name,(args,want,k) in controls.items():
    got, = run([args])
    assert got != want
    print("control",name,k,"detected",got[:92],"vs",want[:92])
print(len(actual),"LOG4 matched")

# LOG3 is absent from the stride-four sample of AB LOG3/4 (odd case ids).
# Instruction-derived edges with 8 per byte, 375 per topic, 3 per word.
def edge(gas, length, offset, topics=3, static=0):
    stack = list(range(topics,0,-1))+[length,offset]
    return list(map(str,[3,8,375,3,512,gas,0,0,0,static]))+["ab"*20,"x"]+[f"{v:064x}" for v in stack]

wide = 1<<64
payload = "ab"*20+"".join(f"{v:064x}" for v in (1,2,3))
edges = [
    (edge(1125,0,wide), "0 0 0 0 0 0 1 "+payload),
    (edge(1124,0,wide), "32 1124 3 0 0 0 0"),
    (edge(1133,1,wide), "36 0 3 0 0 0 0"),
    (edge(0,wide,0), "36 0 3 0 0 0 0"),
    (edge(1138,1,32,2), "33 5 2 2 6 0 0"),
    (edge(1139,1,32,2), "44 0 2 2 6 64 0"),
    (edge(1136,1,31), "0 0 0 1 3 32 1 "+payload+"00"),
    (edge(1139,1,32), "0 0 0 2 6 64 1 "+payload+"00"),
]
results = run([args for args,_ in edges])
assert results == [want for _,want in edges]
for row in results:
    print("LOG3 edge", *row.split()[:7])
