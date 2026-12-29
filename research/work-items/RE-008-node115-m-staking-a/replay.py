"""Static comparison only. Run at the checkout root with python3 -B."""
import csv
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

here = Path(__file__).resolve().parent.relative_to(Path.cwd())
items = here.parent
spec = importlib.util.spec_from_file_location("builder", items / "RE-008-staking-vote-locks-4221ca0/census.py")
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)
builder.FLAGS[-3:-3] = ["-Cllvm-args=-inline-threshold=300", "-Cllvm-args=-import-instr-limit=500"]
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
start, search, mem = 0x3d5dfb0, 0x4556850, 0x64dfb50


def check(ok, label):
    if not ok:
        raise ValueError(label)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def save(name, data):
    if sys.argv[1:] == ["--emit"]:
        (here / name).write_bytes(data)
    check((here / name).read_bytes() == data, name)


def decode(b, va):
    ins = list(Cs(CS_ARCH_X86, CS_MODE_64).disasm(b, va))
    check(sum(i.size for i in ins) == len(b), "decode")
    return ins


def loop(target, obj):
    # Map target instruction indices to compiler indices across the extra row copy.
    a, b = decode(target, start), decode(obj, 0)
    idx = {i: i + (0 if i < 31 else 4 if i < 108 else 2)
           for i in range(24, 115) if i not in (106, 107)}
    for i in range(31, 104):
        x, y = a[i], b[idx[i]]
        check(x.mnemonic == y.mnemonic, f"opcode {i}")
        if x.mnemonic.startswith("j"):
            dest, = [j for j in idx if a[j].address == int(x.op_str, 16)]
            check(b[idx[dest]].address == int(y.op_str, 16), f"edge {i}")
        elif x.mnemonic not in ("nop", "call"):
            rename = {"r13": "r12", "r14": "r13"}
            if 35 <= i <= 81:
                rename["rbx"] = "r14"
            if 45 <= i <= 61:
                rename["r12"] = "r13"
            if 50 <= i <= 62:
                rename["r14"] = "rbx"
            expected = re.sub(r'\b(?:rbx|r1[234])\b', lambda m: rename.get(m[0], m[0]), x.op_str)
            check(expected == y.op_str, f"operand {i} {expected} {y.op_str}")
    for i in range(108, 113):
        x, y = a[i], b[idx[i]]
        check((x.mnemonic, x.op_str) == (y.mnemonic, y.op_str), "compact")
    check(a[113].mnemonic == b[115].mnemonic == "jmp" and int(a[113].op_str,16) == a[24].address and int(b[115].op_str,16) == b[24].address, "loop")
    return [f"{x.address:x} {x.mnemonic} {x.op_str}" for x in a[100:114]]


with open("artifacts/node/115/hl-node", "rb") as f:
    check(hashlib.file_digest(f, "sha256").hexdigest() == digest, "node")
    f.seek(0)
    sec = ELFFile(f).get_section_by_name(".text")
    def read(va, n):
        f.seek(sec["sh_offset"] + va - sec["sh_addr"])
        return f.read(n)
    target = read(start, 584)
    helper = read(search, 509)
    caller = read(0x3c3b790, 325)
    check(any(x.address == 0x3c3b8c2 and x.mnemonic == "call" and x.op_str == hex(start)
              for x in decode(caller, 0x3c3b790)), "caller")
with open("work/index/node-115-fde.tsv") as f:
    frames = [r for r in csv.DictReader(f, delimiter="\t")
              if int(r["start_va"], 16) in (start, search, 0x3c3b790)]
check([(r["start_va"], r["end_va"], r["fde_va"]) for r in frames] ==
      [("0x3c3b790","0x3c3b8d5","0xe534d0"), ("0x3d5dfb0","0x3d5e1f8","0x125d5c4"),
       ("0x4556850","0x4556a4d","0xed0638")], "FDE")
base = "#[allow(dead_code)] mod l1_map {\n" + Path("src/node115-base/src/l1_map.rs").read_text(encoding="utf-8") + "\n}\nuse l1_map::L1Map;\n"
probe = (here / "debit.rs").read_text(encoding="utf-8")
src = base + (items / "RE-008-staking-pending-step-3d6b810/allocator.rs").read_text(encoding="utf-8") + probe
fs = builder.build(src)
(name, (fn,)), = [(k,v) for k,v in fs.items() if "4paid" in k]
obj = fn[-1].data()
fields = builder.fields(fn)
check(len(obj) == 595 and [x[:2] for x in fields] == [(245,9),(377,4),(561,4),(583,9),(591,4)], "extent/fields")
check([r[2] for r in fields[2:]] == ["_Unwind_Resume","_rjem_sdallocx","_Unwind_Resume"]
      and fields[0][2] == "memcmp" and "binary_search_by" in fields[1][2], "symbols")
child, = fs[fields[1][2]]
raw = child[-1].data()
placed = bytearray(raw)
for off, kind, symbol in builder.fields(child):
    check((kind,symbol) == (9,"memcmp"), "search slot")
    struct.pack_into("<i", placed, off, mem - search - off - 4)
check(placed == helper, "search placement")
calls = []
for x in decode(target, start):
    if x.mnemonic == "call":
        calls.append((hex(x.address), hex(x.address+x.size+struct.unpack("<i", x.bytes[-4:])[0])))
check(calls == [("0x3d5e093",hex(mem)),("0x3d5e118",hex(search)),
                ("0x3d5e1ea","0x64df4a0"),("0x3d5e1f3","0x63f0a50")], "calls")
trace = loop(target, obj)
for va in (0x3d5e15a, 0x3d5e15f, 0x3d5e165):
    bad = bytearray(target)
    bad[va-start+{0x3d5e15a:4, 0x3d5e15f:1, 0x3d5e165:3}[va]] ^= 1
    try:
        loop(bytes(bad), obj)
    except ValueError:
        continue
    raise ValueError("missed corruption")
with tempfile.TemporaryDirectory(dir="work") as tmp:
    Path(tmp,"test.rs").write_text(base + probe + (here/"tests.rs").read_text(encoding="utf-8"), encoding="utf-8")
    subprocess.run(["rustc","+1.95.0","--edition=2024","--test","-O","-Coverflow-checks=yes","test.rs"],cwd=tmp,check=True)
    subprocess.run(["./test","--exact","both_storage_modes"],cwd=tmp,check=True)
print(name, len(obj), sha(obj), "target", len(target), sha(target))
print("search raw", sum(x==y for x,y in zip(helper,raw)), "placed 509/509")
print("lookup, debit, compaction and 3 corruption controls passed")
save("body.bin",obj)
doc = dict(target=digest,frames=frames,caller="0x3c3b8c2",calls=calls,flags=builder.FLAGS,
           source_sha256=sha(src.encode()),symbol=name,fields=fields,trace=trace,
           search_fields=builder.fields(child),search_raw_sha256=sha(raw),search_placed_sha256=sha(placed))
save("comparison.json",(json.dumps(doc,indent=2)+"\n").encode())
row = dict(id="node115-staking-withdrawal-debit-3d5dfb0",component="staking",target="node115",
           label="Withdrawal balance filter and in-place collection (0x3d5dfb0)",
           start=start,end=start+584,comparison_mode="extent-mismatch",
           source_kind="Independent Rust 1.95.0 ThinLTO paid collector",
           boundary_basis="Full FDE 0x125d5c4, drain edge and complete paid STT_FUNC",
           target_body_sha256=sha(target),evidence=str(here/"comparison.json"),
           source=dict(path=str(here/"body.bin"),encoding="binary",offset=0,length=len(obj),body_sha256=sha(obj)))
save("original-mismatch.json",(json.dumps(dict(schema_version=1,windows=[row]),indent=2)+"\n").encode())
