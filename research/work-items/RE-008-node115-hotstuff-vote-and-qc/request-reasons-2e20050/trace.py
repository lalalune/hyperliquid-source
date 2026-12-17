"""Static normal-path decision table and two independent offline builds."""
import itertools
import runpy
from pathlib import Path
from subprocess import check_output
from tempfile import TemporaryDirectory
from hashlib import sha256

assert __debug__
here = Path(__file__).resolve().parent
r = runpy.run_path(str(here.parent / "ancestor-batch-exclusion/trace.py"))
edges = {
    0x2e1434b: ("movabs","rbx, 0x8000000000000000"),
    0x2e1442d: ("mov","r8d, 5"),
    0x2e14433: ("call","0x2e20050"),
    0x2e14440: ("je","0x2e145a7"),
    0x2e14478: ("add","rbx, 7"),
    0x2e144a1: ("imul","rdi, rbx, 0x178"),
    0x2e2042e: ("call","0x24240b0"),
    0x24241c3: ("mov","byte ptr [rsp + 0x58], 0"),
    0x24241c8: ("mov","dword ptr [rsp + 0x4c], 0"),
    0x2e2044b: ("movzx","edx, byte ptr [rsp + 0x74]"),
    0x2e2049d: ("je","0x2e204f4"),
    0x2e204ef: ("call","0x26d92b0"),
    0x2e204f9: ("mov","ebp, dword ptr [r12 + 0x2c]"),
    0x2e20500: ("je","0x2e205d3"),
    0x2e205d9: ("je","0x2e206b8"),
    0x2e205e1: ("jmp","0x2e2096c"),
    0x2e20689: ("cmp","dword ptr [rbx], edx"),
    0x2e2068b: ("setl","dl"),
    0x2e2068e: ("jne","0x2e206a2"),
    0x2e20692: ("cmp","dword ptr [rbx + 4], ecx"),
    0x2e20695: ("setb","dl"),
    0x2e20698: ("jne","0x2e206a2"),
    0x2e2069c: ("cmp","dword ptr [rbx + 8], eax"),
    0x2e2069f: ("setb","dl"),
    0x2e206a6: ("jne","0x2e2096c"),
    0x2e206ac: ("cmp","byte ptr [r12 + 0x38], 0"),
    0x2e206b2: ("jne","0x2e2096c"),
    0x2e206d4: ("mov","byte ptr [r12 + 0x38], 1"),
}
r["record"]([(0x2e13ea0,0x2e153c9),(0x2e20050,0x2e20afe),(0x24240b0,0x24243f8)],
            [(0x2e1434b,0x2e144cc),(0x24241a6,0x24241e2),(0x2e203e1,0x2e206da)],
            edges, [(a,-1) for a in edges])
start = 0x2e20689
pos = start - r["va"] + r["offset"]
forms = [i.mnemonic for i in r["decoder"].disasm(r["data"][pos:pos+25],start)
         if i.mnemonic.startswith("set")]
assert len(forms) == 3


def early(now, limit, forms):
    # x86 CMP subtraction flags for the first unequal lane.
    for a, b, op in zip(now, limit, forms):
        a, b = a & 0xffffffff, b & 0xffffffff
        diff = (a-b) & 0xffffffff
        if diff:
            overflow = ((a ^ b) & (a ^ diff)) >> 31
            return {"setl": bool((diff >> 31) ^ overflow), "setb": a < b}[op]
    return False


times = list(itertools.product([-2147483648,-1,0,2147483647], [0,2147483648,4294967295],
                               [0,2147483648,4294967295]))
inputs, expected = [], []
for now, limit, prior, pending in itertools.product(times, times, [-1,0,1], [0,1]):
    inputs.append(" ".join(map(str, (*now,*limit,prior,pending))))
    compare = prior == 1
    accept = not pending and not (compare and early(now, limit, forms))
    expected.append(f"{int(compare)} {int(accept)}")
for lane in range(3):
    mutated = forms.copy()
    mutated[lane] = "setb" if forms[lane] == "setl" else "setl"
    errors = sum(early(a,b,forms) != early(a,b,mutated) for a,b in itertools.product(times,repeat=2))
    assert errors
    print("wrong signedness",lane,errors)
data = "\n".join(inputs)+"\n"
print("vectors", len(inputs), sha256(data.encode()).hexdigest())
flags = ["rustc","+1.95.0","--edition=2024","-O"]
print(check_output(flags[:2]+["-V"],text=True).strip(),*flags)
for _ in range(2):
    with TemporaryDirectory() as tmp:
        exe = Path(tmp)/"check"
        check_output(flags+[here/"check.rs","-o",exe])
        out = check_output([exe],input=data,text=True)
        assert out.splitlines() == expected
        print("passed",len(expected),"accepted",out.count(" 1\n"),sha256(out.encode()).hexdigest())
