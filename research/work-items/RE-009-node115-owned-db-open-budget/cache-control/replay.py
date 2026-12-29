"""Static branch folding over two #115 shared_ptr release FDEs. No target execution."""
from pathlib import Path
import hashlib
import itertools
import struct
import subprocess as sp
import tempfile
import capstone as cs

assert __debug__
packet = Path(__file__).resolve().parent
src = Path("src/node115-owned-db-open")
node = Path("artifacts/node/115/hl-node")
raw = node.read_bytes()
digest = hashlib.sha256(raw).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-009 #115", digest, "capstone", cs.__version__)
for tool in ("rustc", "readelf"):
    print(sp.check_output([tool, "--version"], text=True).splitlines()[0])
rel = sp.check_output(["readelf", "-Wr", node], text=True).splitlines()
for slot, sym in [(0x64ed290, "__libc_single_threaded@GLIBC_2.32"),
                  (0x64e2120, "5c414a0"), (0x64eab60, "5d35150")]:
    [row] = [r for r in rel if r.startswith(f"{slot:016x} ")]
    assert sym in row.split()
    print(row)
fde = {}
for line in Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines()[1:]:
    a, b, _, _, f, *_ = line.split("\t")
    fde[int(a, 16)] = int(b, 16), int(f, 16)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def body(a):
    end, f = fde[a]
    disp, n = struct.unpack_from("<iI", raw, f+8)
    assert f+8+disp == a and a+n == end
    data = raw[a-4096:end-4096]
    ins = list(md.disasm(data, a))
    assert sum(i.size for i in ins) == n
    print("FDE", hex(f), hex(a), hex(end), data.hex())
    return ins


def dest(i):
    return i.address + i.size + i.operands[-1].mem.disp


for a, slot in [(0x4534ac0, 0x64e2120), (0x5c414a0, 0x64eab60)]:
    sites = [hex(i.address) for i in body(a) if i.mnemonic == "call" and
             i.operands[0].type == cs.CS_OP_MEM and dest(i) == slot]
    assert sites
    print("xref", sites, hex(slot))
start = 0x5d350c0
assert [(i.address, i.op_str) for i in body(0x5d35150) if i.mnemonic == "call"] == [
    (0x5d35166, hex(start))]
code = {i.address: i for a in (start, 0x5d35070) for i in body(a)}
for a, i in sorted(code.items()):
    print(f"{a:#x} {i.mnemonic} {i.op_str}".rstrip())


def fold(case, instructions, seen):
    # Track only the packed count word, libc flag, equality and dispatch offsets.
    strong, weak, before, after, released = case
    flags = [before, after]
    events = []
    pc = start
    field = {8: 0, 12: 1}
    counts = [strong, weak]

    def event(label):
        events.append(f"{label}/{counts[0]}/{counts[1]}")

    for _ in range(64):
        seen.add(pc)
        i = instructions[pc]
        pc += i.size
        op, args = i.mnemonic, i.op_str
        if op == "movabs":
            constant = i.operands[1].imm
        elif args == "rdx, qword ptr [rdi + 8]":
            pair = counts[0] | counts[1] << 32
        elif op == "cmp":
            if args == "rdx, rax":
                equal = pair == constant
            elif args == "byte ptr [rax], 0":
                equal = flags.pop(0) == 0
            else:
                assert args.startswith("eax, ")
                equal = old == i.operands[1].imm
        elif op in ("je", "jne", "jmp"):
            if args == "rax":
                assert dispatch == 24
                event("Destroy")
                break
            if op == "jmp" or equal == (op == "je"):
                pc = i.operands[0].imm
        elif op == "ret":
            break
        elif "[rip" in args:
            assert dest(i) == 0x64ed290
        elif op == "mov" and args.startswith("eax, dword"):
            old = counts[field[i.operands[1].mem.disp]]
        elif op == "lea" and args.startswith("edx"):
            delta = i.operands[1].mem.disp
        elif op == "lea" and args.startswith("rcx"):
            offset = i.operands[1].mem.disp
        elif op == "mov" and args.startswith("eax, 0x"):
            delta = i.operands[1].imm
        elif op == "lock xadd" or args.startswith("dword ptr"):
            mem = i.operands[0].mem
            index = field[offset if i.reg_name(mem.base) == "rcx" else mem.disp]
            locked = op == "lock xadd"
            if locked:
                old = counts[index]
            counts[index] = (old + delta) & 0xffffffff
            event(("Strong", "Weak")[index] + ("(Locked)" if locked else "(Plain)"))
        elif args == "qword ptr [rdi + 8], 0":
            counts[:] = [0, 0]
            event("ClearBoth")
        elif op == "call":
            assert i.operands[0].mem.disp == 16
            event("Dispose")
            counts[1] = (counts[1] - released) & 0xffffffff
        elif args.startswith("rax, qword ptr [rax +"):
            dispatch = i.operands[1].mem.disp
        else:
            assert op in ("push", "pop", "endbr64", "sub", "add") or args in (
                "rax, qword ptr [rdi]", "rbx, rdi", "rdi, rbx", "rax, qword ptr [rbx]",
                "qword ptr [rsp + 8], rdi", "rdi, qword ptr [rsp + 8]")
    else:
        raise ValueError("unbounded path")
    return " ".join(events + [f"reads={2-len(flags)}"])


cases = list(itertools.product([1, 2, 0xffffffff], [1, 2, 0xffffffff], range(2), range(2), [0]))
cases += [(1, 2, b, a, 1) for b, a in itertools.product(range(2), repeat=2)]
seen = set()
expected = [fold(c, code, seen) for c in cases]
assert all(a in seen or i.mnemonic == "nop" for a, i in code.items())
for case, line in zip(cases, expected):
    print(case, line)
for a in (0x5d350ce, 0x5d350ef, 0x5d35096, 0x5d35124, 0x5d350b5):
    i = code[a]
    changed = bytearray(i.bytes)
    changed[0 if i.mnemonic == "je" else -1] ^= 4 if i.mnemonic == "lock xadd" else 1
    bad = dict(code)
    try:
        [bad[a]] = md.disasm(bytes(changed), a)
        assert [fold(c, bad, set()) for c in cases] == expected
    except (KeyError, AssertionError, ValueError, UnboundLocalError):
        print("rejected", hex(a))
        continue
    raise ValueError("mutation accepted")
with tempfile.TemporaryDirectory(dir="work") as tmp:
    lib = Path(tmp)/"libopen.rlib"
    exe = Path(tmp)/"probe"
    for opt in ("0", "3"):
        rust = ["rustc", "--edition=2021", "-C", "opt-level="+opt]
        sp.run(rust + ["--crate-name=node115_owned_db_open", "--crate-type=rlib",
                       src/"lib.rs", "-o", lib], check=True)
        sp.run(rust + ["--extern", f"node115_owned_db_open={lib}", packet/"probe.rs",
                       "-o", exe], check=True)
        actual = sp.check_output([exe], input="".join(" ".join(map(str, c))+"\n" for c in cases),
                                 text=True).splitlines()
        assert actual == expected
        print("opt", opt, "traces", len(actual), "matched")
