"""#115 static ownership projection, using the sibling packet's FDE/ELF reader."""
from pathlib import Path
import runpy
import contextlib
import io
import itertools
import hashlib
import subprocess as sp
import tempfile

assert __debug__
packet = Path(__file__).resolve().parent
src = Path("src/node115-owned-db-open")
with contextlib.redirect_stdout(io.StringIO()):
    reader = runpy.run_path(str(packet.parent/"cache-control/replay.py"))
body, md = reader["body"], reader["md"]
print("RE-009 #115", reader["digest"], "capstone", reader["cs"].__version__)
print(sp.check_output(["rustc", "--version"], text=True).strip())


def select(a, ranges):
    with contextlib.redirect_stdout(io.StringIO()):
        whole = body(a)
    print("FDE", hex(a), tuple(map(hex, reader["fde"][a])),
          hashlib.sha256(b"".join(i.bytes for i in whole)).hexdigest())
    result = {}
    for lo, hi in ranges:
        part = [i for i in whole if lo <= i.address < hi]
        assert sum(i.size for i in part) == hi-lo
        for i in part:
            print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
            result[i.address] = i
    return result


evm = select(0x4524660, [(0x4524725, 0x4524732), (0x452476f, 0x4524887),
                         (0x4524894, 0x452491b)])
base = select(0x3d5ed10, [(0x3d5ed2a, 0x3d5ed30), (0x3d5eddc, 0x3d5ee87),
                         (0x3d5eec4, 0x3d5eec9), (0x3d5fab2, 0x3d5facf)])
core = select(0x5828160, [(0x5828171, 0x5828174), (0x58281a3, 0x582822d)])
family = select(0x3dc2360, [(0x3dc23c4, 0x3dc23c6), (0x3dc246d, 0x3dc2558)])
other = select(0x5b9ae60, [(0x5b9aec4, 0x5b9aec6), (0x5b9af73, 0x5b9b059)])


def edge(code, site, target):
    assert code[site].mnemonic == "call" and code[site].operands[0].imm == target


edge(evm, 0x4524882, 0x3d5ed10)
edge(base, 0x3d5ee82, 0x3dc2360)
edge(core, 0x5828228, 0x5b9ae60)
edge(evm, 0x45248dd, 0x4534ac0)
assert base[0x3d5ed2d].op_str == "r13, rdi"
assert base[0x3d5eec4].op_str == "qword ptr [rsp + 0x58], r13"
assert base[0x3d5ee72].op_str == "rdi, [rsp + 0xe8]"
assert base[0x3d5faba].op_str == "rcx, qword ptr [rsp + 0x58]"
assert base[0x3d5fabf].op_str == "qword ptr [rcx + 0x28], rax"
assert base[0x3d5facb].op_str == "xmmword ptr [rcx + 0x18], xmm0"
assert evm[0x452487f].op_str == "r8d, r8d"
assert evm[0x452481b].op_str == "xmmword ptr [rsp + 0x38], xmm0"
assert evm[0x4524818].mnemonic == "xorps"
assert evm[0x45247e9].op_str == "qword ptr [rsp + 8], r15"
assert evm[0x4524849].op_str == "rax, qword ptr [rsp + 8]"
assert evm[0x4524866].op_str == "qword ptr [rsp + 0x30], rax"
assert evm[0x452487a].op_str == "rsi, [rsp + 0x28]"
assert evm[0x452479c].operands[1].imm == evm[0x452485d].operands[1].imm == 1
assert [a for a, i in evm.items() if i.mnemonic == "lock inc"] == [0x45247c1, 0x4524853]
assert [a for a, i in evm.items() if i.mnemonic == "lock dec" and a > 0x45248dd] == [
    0x45248e7, 0x452490c]


def project(code, pc, stop, record, counts):
    # Static branch folding for one clone. Pointers are small abstract owner IDs.
    regs = {}
    for _ in range(30):
        if pc == stop:
            break
        i = code[pc]
        pc += i.size
        ops = i.operands
        reg = i.reg_name(ops[0].reg) if ops else None
        if i.mnemonic == "mov":
            regs[reg] = record[ops[1].mem.disp//8] if ops[1].type == 3 else ops[1].imm
        elif i.mnemonic == "test":
            zero = regs[reg] == 0
        elif i.mnemonic == "cmp":
            zero = record[ops[0].mem.disp//8] == ops[1].imm
        elif i.mnemonic == "xor":
            regs[reg] = 0
        elif i.mnemonic == "lock inc":
            owner = regs[i.reg_name(ops[0].mem.base)]
            assert 1 <= owner <= 3
            counts[owner-1] += 1
            positive = counts[owner-1] < 1 << 63
        elif i.mnemonic in ("je", "jle", "jg", "jmp"):
            if (i.mnemonic == "jmp" or i.mnemonic == "je" and zero or
                    i.mnemonic == "jle" and not positive or i.mnemonic == "jg" and positive):
                pc = ops[0].imm
        elif i.mnemonic == "ud2":
            raise OverflowError
        else:
            raise ValueError(i.mnemonic)
    else:
        raise ValueError("nonterminating clone")
    names = ("edx", "rsi", "rax", "rcx") if "rax" in regs else ("r10d", "r11", "r8", "r9")
    return tuple(regs.get(name, 0) for name in names)


heads = [(base, 0x3d5eddc, 0x3d5ee20), (core, 0x58281a3, 0x58281e3)]
tails = [(family, 0x3dc24f2, 0x3dc24d3), (other, 0x5b9aff2, 0x5b9afd3)]
for code, start, stop in tails:
    assert code[start].operands[1].mem.scale == 2
    assert code[stop+22].operands[1].imm == 32
    assert [code[stop+k].operands[0].mem.disp for k in (0, 5, 10, 15)] == [-24, -16, -8, 0]


def expected(rows, head, tail):
    counts = [1, 1, 1]
    out = [project(*head, rows[0], counts)]
    out.extend(project(*tail, row, counts) for row in rows[1:])
    return " ".join("".join(map(str, row)) for row in out) + f" counts {counts}"


records = [(tag, cache, env, primary) for (tag, cache), env, primary in
           itertools.product([(0, 0), (1, 0), (1, 2), (1, 3)], (0, 1), (0, 2, 3))]
cases = [(r,) for r in records] + list(itertools.product(records, repeat=2)) + [records]
answers = [expected(rows, heads[0], tails[0]) for rows in cases]
assert answers == [expected(rows, heads[1], tails[1]) for rows in cases]
for rows, line in zip(cases, answers):
    print(rows, line)
for code, start, stop in heads + tails:
    try:
        project(code, start, stop, (1, 2, 1, 3), [1, (1 << 63)-1, 1])
    except OverflowError:
        print("static overflow trap", hex(start))
    else:
        raise ValueError("missing trap")
    bad = dict(code)
    ins = bad[start]
    data = bytearray(ins.bytes)
    data[-1] ^= 8
    [bad[start]] = md.disasm(bytes(data), start)
    counts = [1, 1, 1]
    assert project(bad, start, stop, (1, 2, 1, 3), counts) != (1, 2, 1, 3)
    print("rejected field swap", hex(start))
stdin = "".join(" ".join(str(v) for r in rows for v in r)+"\n" for rows in cases)
with tempfile.TemporaryDirectory(dir="work") as tmp:
    lib = Path(tmp)/"libopen.rlib"
    exe = Path(tmp)/"probe"
    for opt in ("0", "3"):
        rust = ["rustc", "--edition=2021", "-C", "opt-level="+opt]
        sp.run(rust + ["--crate-name=node115_owned_db_open", "--crate-type=rlib",
                       src/"lib.rs", "-o", lib], check=True)
        sp.run(rust + ["--extern", f"node115_owned_db_open={lib}", packet/"probe.rs",
                       "-o", exe], check=True)
        actual = sp.check_output([exe], input=stdin, text=True).splitlines()
        assert actual[:2] == ["layout 32 0 16 24", "evm 1 4 1"]
        assert actual[2:] == answers
        print("opt", opt, actual[:2], len(answers), "matched")
