"""Check the repeated indentation block and its two different exit tests."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from census import Image, SHA, VA, epoch, NAMES, arms, decode, bindings, trace, digest, pc

if not __debug__:
    raise RuntimeError("requires assertions")


def loops(body, base, rows, verbose=True):
    code = {i.address: i for i in decode(body)}
    refs = {r["offset"]: r for r in rows}
    reserve, = {int(r["function"], 16) for r in rows
                if r.get("helper") == "do_reserve_and_handle"}
    for start in (1008, 1360):
        pos = start
        ops = []
        while pos < start + 72:
            i = code[pos]
            if verbose:
                print(hex(base+pos), pos, i.bytes.hex(), i.mnemonic, i.op_str)
            pos += i.size
            if i.mnemonic.startswith("j"):
                arg = str(int(i.op_str, 16) - start)
            elif i.mnemonic == "call" and i.op_str != "r14":
                assert i.bytes[0] == 232 and pc(body, base, pos-4) == reserve
                assert refs[pos-4]["helper"] == "do_reserve_and_handle"
                arg = "reserve"
            else:
                arg = i.op_str
            ops.append(i.mnemonic + " " + arg)
        assert pos == start + 72
        assert ops == """mov rax, qword ptr [r15]
sub rax, r12
cmp r13, rax
ja 41
mov rdi, qword ptr [r15 + 8]
add rdi, r12
mov rsi, rbp
mov rdx, r13
call r14
add r12, r13
mov qword ptr [r15 + 0x10], r12
dec rbx
jne 0
jmp 72
mov ecx, 1
mov r8d, 1
mov rdi, r15
mov rsi, r12
mov rdx, r13
call reserve
mov r12, qword ptr [r15 + 0x10]
jmp 11""".splitlines()
    assert body[1008:1069] == body[1360:1421]
    assert body[1074:1080] == body[1426:1432]
    shift = 0 if base == VA else -3
    for begin, end, exit_at in [(971, 1008, 1080), (1333+shift, 1360, 1432)]:
        block = [i for k, i in code.items() if begin <= k < end]
        assert block[0].address == begin
        if verbose:
            print("entry", begin, body[begin:end].hex())
        first = begin == 971
        src = "r14" if first else "rbp"
        expected = [] if first else ["test rbx, rbx", "je 0x598"]
        expected += [f"mov r13, qword ptr [{src} + 0x10]", "test r13, r13"]
        if first:
            expected.append("mov qword ptr [rsp + 0x10], r14")
        expected += [f"je {exit_at:#x}", f"mov rbp, qword ptr [{src} + 8]"]
        assert [i.mnemonic+" "+i.op_str for i in block[:-2]] == expected
        load, pad = block[-2:]
        assert load.bytes[:3].hex() == "4c8b35" and pad.mnemonic == "nop"
        slot = load.address + load.size - 4
        assert refs[slot]["external"] == "memcpy"
        assert pc(body, base, slot) == int(refs[slot]["destination"], 16)
    for at, branch in [(1080, 2275), (1432, 2491-shift)]:
        seq = [i for k, i in code.items() if at <= k < at+7]
        if at == 1080 and base == VA:
            assert seq[0].op_str == "rsi, qword ptr [r15]" and seq[0].mnemonic == "mov"
            seq = seq[1:]
            assert seq[0].op_str == "rsi, r12"
        else:
            assert seq[0].op_str == "qword ptr [r15], r12"
        assert [i.mnemonic for i in seq] == ["cmp", "je"]
        assert int(seq[1].op_str, 16) == branch
        if verbose:
            print("exit", at, body[at:seq[1].address+seq[1].size].hex(), "full", branch)


def main():
    assert len(sys.argv) == 3 and Path(sys.argv[1]).resolve() != Path(sys.argv[2]).resolve()
    node = Image(Path("artifacts/node/115/hl-node"), SHA)
    target = node.body(VA)
    print(SHA, node.frames[VA], digest(target))
    for index, folder in enumerate(sys.argv[1:]):
        im, base, symbol, obj, rel = epoch.candidate(Path(folder)/"ordinary", NAMES[0])
        body = im.body(base)
        assert arms.compare(obj, body, rel)["relocation_qualified"]
        info = trace(target, body)
        left = bindings(node, VA, rel, True)
        right = bindings(im, base, rel, False, left)
        print(symbol, im.frames[base], digest(body), digest(obj), len(info["branches"]), len(rel))
        if index:
            assert previous == (obj, body, rel)
        previous = obj, body, rel
        for data, addr, rows in [(target, VA, left), (body, base, right)]:
            loops(data, addr, rows, not index)
        for begin in (1008, 1360):
            diff = [k for k in range(begin, begin+72) if target[k] != body[k]]
            assert set(diff) <= set(range(begin+62, begin+66))
            print("loop", begin, "raw", 72-len(diff), "/72 differences", diff)
    for data, addr, rows in [(target, VA, left), (body, base, right)]:
        for k in [984, 1017, 1039, 1046, 1070, 1077, 1370, 1398, 1436]:
            bad = bytearray(data)
            bad[k] ^= 1
            try:
                loops(bytes(bad), addr, rows, False)
            except (AssertionError, KeyError, ValueError):
                print("rejected", hex(addr+k), k)
            else:
                raise AssertionError(k)
    print("PASS")


if __name__ == "__main__":
    main()
