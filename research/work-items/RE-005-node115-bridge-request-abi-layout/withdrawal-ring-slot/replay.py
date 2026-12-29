"""Verify ring search plus occupied storage."""
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_OP_MEM

sys.path.insert(0, "tools")
from elf_index import sections
from fde_extents import eh_frame_records

here = Path(__file__).resolve().parent
target = Path("artifacts/node/115/hl-node")
data = target.read_bytes()
digest = hashlib.sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-005 #3917 node #115", digest)
sec = sections(data)
text = next(s for s in sec if s["name"] == ".text")
_, fdes = eh_frame_records(data, sec)
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
ops = {}
for start in [0x3cddd50, 0x45521d0]:
    fde, = [f for f in fdes if f["start"] == start]
    off = text["offset"] + start - text["address"]
    body = data[off:off + fde["end"] - start]
    print("FDE", hex(start), hex(fde["end"]), hex(off), hashlib.sha256(body).hexdigest())
    instructions = list(md.disasm(body, start))
    assert sum(i.size for i in instructions) == len(body)
    for i in instructions:
        ops[i.address] = i
        if (start == 0x45521d0 or 0x3cddee0 <= i.address <= 0x3cddf09 or
                0x3cddfa2 <= i.address <= 0x3cde013 or
                0x3cde032 <= i.address <= 0x3cde060):
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or "-")

def run(*args):
    return subprocess.check_output(args, text=True)

def check_got(path):
    line, = [s for s in run("readelf", "-rW", path).splitlines()
             if s.startswith("00000000064dfb50 ")]
    assert "R_X86_64_GLOB_DAT" in line and line.split()[4].split("@")[0] == "memcmp"
    print(line)

check_got(target)
assert ops[0x3cddee8].op_str == "0x45521d0"
assert ops[0x3cddfb1].op_str == "0x3cde032"
assert ops[0x3cde060].op_str == "0x3cde18a"
assert ops[0x3cde054].operands[2].imm == 104
assert ops[0x3cde05c].operands[1].imm == 32
calls = [i for i in instructions if i.mnemonic == "call"]
assert len(calls) == 5
for i in calls:
    assert i.address + i.size + i.operands[0].mem.disp == 0x64dfb50
print(run("ld", "--version").splitlines()[0])
src = Path("src/node115-bridge-request-abi/src")
assert start == 0x45521d0 and fde["end"] == 0x4552397
with tempfile.TemporaryDirectory(dir="work") as temp:
    root = Path(temp)
    for build in range(2):
        for module in ("lib", "ring"):
            obj = root / (module+".o")
            subprocess.run(["rustc", "--edition=2021", "--crate-type=lib", "-O",
                            "--emit=obj", src/(module+".rs"), "-o", obj], check=True)
            data_obj = obj.read_bytes()
            section, = [s for s in sections(data_obj)
                        if s["name"].startswith(".text.") and "withdrawal_position" in s["name"]]
            raw = data_obj[section["offset"]:section["offset"]+section["size"]]
            block, = [b for b in run("readelf", "-rW", obj).split("\n\n")
                      if ".rela"+section["name"] in b]
            print(module, block.strip())
            rels = [line.split() for line in block.splitlines() if "R_X86" in line]
            assert [int(row[0], 16) for row in rels] == [i.address+2-start for i in calls]
            assert all(row[2] == "R_X86_64_GOTPCREL" and row[4:] == ["memcmp","-","4"]
                       for row in rels)
            if module == "lib":
                crate_raw = raw
            else:
                assert raw == crate_raw
        assert len(raw) == len(body)
        print("unlinked", hashlib.sha256(raw).hexdigest(), "differences",
              [j for j, (a,b) in enumerate(zip(raw,body)) if a != b])
        for shift in (0, 8):
            script = root / "layout.ld"
            script.write_text((here/"place.ld").read_text(encoding="utf-8").replace("0x64dfb50", hex(0x64dfb50+shift)), encoding="utf-8")
            elf = root / "ring.so"
            subprocess.run(["ld", "-shared", "-T", script, obj, "-o", elf], check=True)
            sym, = [s for s in run("nm", "-S", elf).splitlines() if "withdrawal_position" in s]
            va, size = [int(v,16) for v in sym.split()[:2]]
            frame, = [s for s in run("readelf", "-wf", elf).splitlines() if " FDE " in s]
            print(sym, frame)
            assert va == start and size == len(body)
            assert f"pc={va:016x}..{va+size:016x}" in frame
            linked = elf.read_bytes()
            sec_text, = [s for s in sections(linked) if s["name"] == ".text"]
            pos = sec_text["offset"]+va-sec_text["address"]
            candidate = linked[pos:pos+size]
            diff = [j for j, (a,b) in enumerate(zip(candidate,body)) if a != b]
            print("build", build, "GOT shift", shift, "differences", diff)
            if shift:
                assert diff == [i.address+2-start for i in calls]
            else:
                check_got(elf)
                assert candidate == body
                assert candidate == bytes.fromhex((here/"linked.hex").read_text(encoding="utf-8"))
                print("raw equal", size, hashlib.sha256(candidate).hexdigest(), candidate.hex())
                for j in (0, 0x44, size-1):
                    altered = bytearray(candidate)
                    altered[j] ^= 1
                    assert altered != body
                    print("rejected bit flip", j)

# Static split at the first low-address key, then the midpoint reductions
# of the two target loops. Model full logical rows including unaffected data.
def search(keys, split, q):
    first, count = 0, len(keys)
    if count > split:
        if keys[split] == q:
            return 0, split
        if keys[split] < q:
            first, count = split, count-split
        else:
            count = split
    if not count:
        return 1, 0
    while count > 1:
        half = count >> 1
        if keys[first+half] <= q:
            first += half
        count -= half
    return int(keys[first] != q), first + int(keys[first] < q)

rows, answers = [], []
for cap in [0,1,2,3,4,5,7,8,11,16,32,63,64,65]:
    heads = range(max(1,cap)) if cap <= 16 else [0,1,cap//2,cap-1]
    lengths = range(cap+1) if cap <= 16 else [1,cap-1,cap]
    for head in heads:
        for n in lengths:
            keys = [bytes(31)+bytes([2*j+1]) for j in range(n)]
            values = [(j+1).to_bytes(8,"little")*9 for j in range(n)]
            original = b"".join(k+v for k,v in zip(keys,values))
            for q in range(2*n+1):
                rows.append(bytes([cap,head,n,q]))
                miss, idx = search(keys, cap-head, bytes(31)+bytes([q]))
                result = bytes([miss,idx])
                if miss:
                    answers.append(result+original)
                else:
                    offset = idx*104+32
                    answers.append(result+values[idx]+original[:offset]+bytes(range(72))+original[offset+72:])
print("cases",len(rows),"hits",sum(a[0]==0 for a in answers))
with tempfile.TemporaryDirectory(dir="work") as tmp:
    for opt in ("0", "3"):
        lib = Path(tmp) / "libabi.rlib"
        exe = Path(tmp) / "probe"
        cmd = ["rustc", "--edition=2021", "-C", "opt-level="+opt]
        subprocess.run(cmd + ["--crate-type=rlib", "--crate-name=node115_bridge_request_abi",
                       "src/node115-bridge-request-abi/src/lib.rs", "-o", lib], check=True)
        subprocess.run(cmd + [here/"probe.rs", "--extern", f"node115_bridge_request_abi={lib}",
                              "-o", exe], check=True)
        output = subprocess.check_output([exe], input=b"".join(rows))
        assert output == b"".join(answers)
        print("opt", opt, "equal", len(output), hashlib.sha256(output).hexdigest())
