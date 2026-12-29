"""Static close edges and synthetic shared owner traces for RE-009."""
import contextlib
import io
import itertools
import json
import runpy
import struct
import subprocess as sp
import tempfile
from pathlib import Path

assert __debug__
q = Path(__file__).resolve().parent
src = Path("src/node115-owned-db-open")
with contextlib.redirect_stdout(io.StringIO()):
    r = runpy.run_path(str(q.parent / "retained-options/replay.py"))
extent, fde, slots, sha, cs = (r[k] for k in ("extent", "fde", "slots", "sha", "cs"))
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
print("RE-009 node115", sha(r["raw"]), "capstone", cs.__version__)
print(sp.check_output(["rustc", "-V"], text=True).strip())
owners = {0x1697b60: (0x16955d0, 0x169ae80), 0x38fbf60: (0x38f8cd0, 0x3d92480),
          0x563bed0: (0x52474b0, 0x5b21a70)}
code = {}
for a in [*owners, *itertools.chain(*owners.values()), 0x5c40c00, 0x5c40d00, 0x1697d00,
          0x5d35a10, 0x5d35970, 0x5d343c0, 0x5d350c0, 0x5d54ef0]:
    body = extent(a)
    print("FDE", hex(a), list(map(hex, fde[a])), sha(body))
    ins = list(md.disasm(body, a))
    assert sum(i.size for i in ins) == len(body)
    for i in ins:
        code[i.address] = i
        if (a in owners and i.address-a < 0xa5) or a in (0x5c40c00, 0x5d35a10, 0x5d35970):
            print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())

def rip(i):
    return i.address + i.size + i.operands[-1].mem.disp

def verify(c, got):
    for a, (tree, record) in owners.items():
        for k, s in [(12, "r15, [rbx + 0x48]" if a == 0x1697b60 else "r15, [rdi + 0x48]"),
                     (24, "rdi, qword ptr [rbx + 0x40]"), (42, "rsi, qword ptr [rbx + 0x10]"),
                     (63, "rdi, qword ptr [rbx + 0x30]"), (67, "r12, qword ptr [rbx + 0x38]"),
                     (86, "r15, [rdi + 0x20]"), (128, "rax, qword ptr [rbx + 0x60]")]:
            assert c[a+k].op_str == s, (hex(a+k), c[a+k].op_str)
        for k, to in [(19, 0x5c40c00), (37, tree), (93, record)]:
            assert c[a+k].mnemonic == "call" and c[a+k].operands[0].imm == to
        for k, slot, dest in [(28,0x64e20f8,0x5d35a10), (57,0x64df4a0,0x635de30),
                              (122,0x64df4a0,0x635de30),
                              (147 if a == 0x1697b60 else 159,0x64e2100,0x1697d00)]:
            assert rip(c[a+k]) == slot and got[slot] == dest
        assert c[a+137].mnemonic == "lock dec"
    for v in (0x5c40c77,0x5c40cb1):
        assert c[v].operands[0].imm == 0x5c40d00
    assert c[0x5c40c15].op_str == "qword ptr [rdi], 0"
    assert c[0x5c40c20].op_str == "qword ptr [rdi + 0x10], 0"
    assert c[0x5c40ca0].operands[1].mem.disp == 0x110 and c[0x5c40ca8].op_str == "r15"
    assert got[rip(c[0x5c40c86])] == 0x5d343c0
    # Resolve the conditional fast path only, without assuming dynamic DB type.
    vtable = rip(c[0x5d35a37]) + c[0x5d35a3e].operands[1].imm
    slot = vtable + c[0x5d35a26].operands[1].mem.disp
    assert vtable == 0x64c82c0 and slot == 0x64c82d8
    assert got[slot] == got[rip(c[0x5d35a2a])] == 0x5d35970
    assert c[0x5d35a31].op_str == "0x5d35ac0" and c[0x5d35a31].mnemonic == "jne"
    for v, to in [(0x5d35a5d,0x5d350c0), (0x5d359a3,0x5d350c0),
                  (0x5d35a65,0x5d54ef0), (0x5d359ab,0x5d54ef0)]:
        assert c[v].operands[0].imm == to
    return c[0x1697bb6].operands[1].mem.disp

step = verify(code, slots)
for slot in (0x64e20a0,0x64e20f8,0x64e2100,0x64c82d8,0x64ed298):
    print("R_X86_64_RELATIVE", hex(slot), hex(slots[slot]))
    try:
        verify(code, {**slots, slot:slots[slot]+1})
    except AssertionError:
        print("rejected slot",hex(slot))
    else:
        raise AssertionError(slot)
for v in (0x1697b73,0x38fbf78,0x563bf26,0x5c40ca0,0x5d35a26):
    bad = bytearray(code[v].bytes)
    bad[-1] ^= 1
    try:
        verify({**code, v:next(md.disasm(bad,v))}, slots)
    except AssertionError:
        print("rejected instruction", hex(v))
    else:
        raise AssertionError(v)

base = Path("research/work-items/RE-002-node115-rust-vendor-wave5-census")
rec, = (x for x in json.loads((base/"census.json").read_text(encoding="utf-8"))["records"] if x["start"]==0x5c40c00)
a, off = rec["start"], rec["source_offset"]
body = (base/"bodies.bin").read_bytes()[off:off+rec["end"]-a]
target = extent(a)
assert sha(body)==rec["source_body_sha256"] and sha(target)==rec["target_body_sha256"]
linked = bytearray(body)
for fix, to in zip(rec["relocations"], (0x5c40d00,0x64e20a0,0x64df4a0,0x5c40d00), strict=True):
    k = fix["offset"]
    assert fix["width"]==4 and fix["kind"] in (4,9) and fix["addend"]==-4
    struct.pack_into("<i",linked,k,to-a-k-4)
    print("clear placement",k,fix["kind"],hex(to))
assert linked==target
print("clear",len(body),sha(body),"raw differences",[i for i,(x,y) in enumerate(zip(body,target)) if x!=y],
      "placed",sha(linked))

requests, expected = [], []
for n, period, mode, dirs, refs in itertools.product(
        [0,1,2,11,12,20,21,145], [1,5,200], range(4), range(3), [0,1,2,8]):
    requests.append(f"{n} {period} {mode} {dirs} {refs}")
    retained = "".join(f" r{p//32}" for p in range(0,32*(n+1),step))
    if mode in (1,2) or (mode==3 and n):
        expected.append(retained)
        continue
    keys = [f"k{i%period}" for i in range(n)] + (["default"] if n else [])
    table = dict(zip(keys,range(10,len(keys)+10)))
    close = "".join(f" h{table[k]}" for k in sorted(table))+" c97"+retained
    if dirs == 1:
        close += " d0"
    line = (" A B"+close if refs else " A"+close+" B")+" C"
    expected.append(line+(" d0" if dirs==2 else ""))
payload = ("\n".join(requests)+"\n").encode()
print("requests",len(requests),sha(payload))
with tempfile.TemporaryDirectory(dir="work") as t:
    lib = Path(t)/"libnode115_owned_db_open.rlib"
    exe = Path(t)/"probe"
    for level in (0,3):
        rust = ["rustc","--edition=2021",f"-Copt-level={level}"]
        sp.run(rust+["--crate-name=node115_owned_db_open","--crate-type=rlib",
                     src/"lib.rs","-o",lib],check=True)
        sp.run(rust+[q/"probe.rs","--extern",f"node115_owned_db_open={lib}","-o",exe],check=True)
        out = sp.check_output([exe],input=payload)
        traces = out.decode().splitlines()
        assert traces==expected, next(((i,x,y) for i,(x,y) in enumerate(zip(traces,expected)) if x!=y),len(traces))
        print(level,"matched",len(traces),sha(out))
