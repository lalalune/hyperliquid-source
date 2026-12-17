"""Offline differential against the forward cursor, using the sibling FDE decoder."""
import contextlib
import io
from pathlib import Path
import runpy
import subprocess

if not __debug__:
    raise SystemExit("assertions required")
with contextlib.redirect_stdout(io.StringIO()) as capture:
    base = runpy.run_path(str(Path(__file__).parent.parent/"withdrawal-leaves"/"replay.py"))
print(*capture.getvalue().splitlines()[:10],sep="\n")
code,cs = base["code"],base["cs"]
checks = {}


def pin(va,expected):
    i = code[va]
    print(hex(va),i.bytes.hex(),i.mnemonic,i.op_str)
    assert i.mnemonic+" "+i.op_str == expected,expected
    checks[va] = expected


def cursor(leaf):
    # Recover the handle stream independently of Rust's recursive walk.
    children = {1:[2,3],2:list(range(4,10)),3:list(range(10,16))}
    parent = {child:(p,k) for p,row in children.items() for k,child in enumerate(row)}
    count = {p:len(row)-1 for p,row in children.items()}
    out = []
    p,k = 4,0
    for remaining in reversed(range(71)):
        level = 0
        while k >= count.get(p,5):
            out.append((p,leaf+96*bool(level)))
            p,k = parent[p]
            level += 1
        if level:
            print("separator",p,level,k,"remaining",remaining)
            p = children[p][k+1]
            for _ in range(level-1):
                p = children[p][0]
            k = 0
        else:
            k += 1
    assert (p,k)==(15,5)
    while p:
        out.append((p,leaf+96*(p in children)))
        p = parent.get(p,(0,0))[0]
    return out+[(91,288)]


traces = []
for site,a,leaf,_,_ in base["cases"]:
    compact = leaf == 16
    first = leaf in (1160,368)
    up = a+(0x1d0 if compact else 0x200)
    right = a+(0x58 if compact else 0x5f)
    pin(right,"lea rcx, [r15 + r14*8]")
    pin(right+4,f"add rcx, {leaf+8:#x}")
    pin(a+(0x150 if compact else 0x160),f"mov rdi, qword ptr [rdi + {leaf:#x}]")
    pin(up,"mov r15, qword ptr [rdi"+(" + 0x160" if first else "")+"]")
    pin(up+(20 if first else 16),f"movzx r14d, word ptr [rdi + {str(8) if compact else hex(leaf-8)}]")
    pin(up-(16 if compact else 21),f"mov ebp, {leaf:#x}")
    call = up+(35 if compact else 42 if first else 38)
    pin(call-11,f"mov esi, {leaf+96:#x}")
    pin(call-6,"cmove rsi, rbp")
    pin(call,"call rbx")
    pin(call+8,f"cmp r14w, word ptr [r15 + {leaf-6:#x}]")
    pin(call+(13 if compact else 16),f"jae {up:#x}")
    got = code[up-(11 if compact else 16)]
    assert got.mnemonic=="mov" and got.address+got.size+got.disp==0x64df4a0
    traces.append(f"drain {leaf} {cursor(leaf)}")

for va,line in checks.items():
    data = bytearray(code[va].bytes)
    data[-1] ^= 1
    m = next(cs.disasm(bytes(data),va),None)
    assert m is None or m.mnemonic+" "+m.op_str != line
print("rejected flips",len(checks))
for profile in [[],["--release"]]:
    cmd = ["cargo","test","--offline","--locked","--manifest-path","src/bridge/Cargo.toml",
           *profile,"--test","withdrawal_selection","drain_child_edges_and_final_ancestor_chain",
           "--","--exact","--nocapture"]
    print(" ".join(cmd))
    lines = subprocess.check_output(cmd,text=True).splitlines()
    got = [line for line in lines if line.startswith("drain ")]
    print(*got,sep="\n")
    assert got == traces
    print("matched",len(got),"traces",len(got)*16,"callbacks")
