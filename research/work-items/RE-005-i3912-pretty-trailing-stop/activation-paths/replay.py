"""Static path comparison for the borrowed Option serializer, RE-005."""
from pathlib import Path
import sys
import capstone as cs

sys.path.insert(0, "research/work-items/RE-005-i3912-pretty-trailing-stop")
from census import Image, SHA, digest

if not __debug__:
    raise RuntimeError("requires assertions")
print(SHA, sys.version.split()[0], cs.__version__)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
roles = ("do_reserve_and_handle", "format_escaped_str_contents", "SerializeStruct$GT$3end")
original = 0x46d4190
node = Image(Path("artifacts/node/115/hl-node"), SHA)


def paths(body, start, calls, borrowed, verbose):
    code = {i.address: i for i in md.disasm(body, start)}
    assert sum(i.size for i in code.values()) == len(body) == 2667
    seen = set()
    traces = {}
    todo = [(start+1548, (), ())]
    while todo:
        pc, choices, ops = todo.pop()
        assert pc in code and len(ops) < 70
        seen.add(pc)
        i = code[pc]
        after = pc+i.size
        op = i.mnemonic + " " + i.op_str
        if borrowed:
            op = op.replace("r14", "TEMP").replace("rbx", "r14").replace("TEMP", "rbx")
        if i.group(cs.CS_GRP_JUMP):
            dst = i.operands[0].imm
            if i.mnemonic == "jmp":
                todo.append((dst, choices, ops))
            else:
                assert i.mnemonic in ("jno", "je", "jbe")
                for taken in (False, True):
                    todo.append((dst if taken else after, choices+(int(taken),),
                                 ops+(i.mnemonic,)))
            continue
        if i.mnemonic == "call":
            dst = i.operands[0].imm
            assert dst in calls
            op = "call " + calls[dst]
        ops += (op,)
        if op == "xor eax, eax" and len(ops) > 3:
            assert ops[-2] == "call " + roles[2]
            load = "mov rbx, qword ptr [r15]"
            assert ops.count(load) == 1
            index = ops.index(load)
            assert index == (0 if borrowed else (5 if choices[0] else 3))
            assert choices not in traces
            traces[choices] = (load,) + ops[:index] + ops[index+1:]
        else:
            todo.append((after, choices, ops))
    assert set(traces) == {(0,0), (0,1)} | {(1,a,b) for a in range(2) for b in range(2)}
    if verbose:
        for pc in sorted(seen):
            i = code[pc]
            print(f"{pc:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
        print("instructions", len(seen), "bytes", sum(code[x].size for x in seen))
    return traces


def report(im, addr, calls):
    for a in [addr, *calls]:
        print(hex(a), hex(im.frames[a]["end"]), hex(im.frames[a]["fde"]),
              digest(im.body(a)), calls.get(a, "writer"))


targets = dict(zip([0x43bd910, 0x46708b0, 0x4719120], roles))
report(node, original, targets)
expected = paths(node.body(original), original, targets, False, True)
assert len(sys.argv) == 3 and Path(sys.argv[1]).resolve() != Path(sys.argv[2]).resolve()
results = []
for folder in sys.argv[1:]:
    im = Image(Path(folder) / "borrowed/tagged_arm_rmp")
    symbols = {s["st_value"]: s.name for s in im.elf.get_section_by_name(".symtab").iter_symbols()
               if s["st_size"]}
    start, = [a for a, name in symbols.items() if "TrailingStopOrderAction" in name and "serialize" in name]
    body = im.body(start)
    calls = {}
    for i in md.disasm(body, start):
        if i.mnemonic == "call" and i.operands[0].type == cs.CS_OP_IMM:
            a = i.operands[0].imm
            for role in roles:
                if role in symbols.get(a, ""):
                    calls[a] = role
    assert len(calls) == 3 and set(calls.values()) == set(roles)
    report(im, start, calls)
    actual = paths(body, start, calls, True, not results)
    assert expected == actual
    results.append(body)
assert results[0] == results[1]
for key, ops in sorted(expected.items()):
    print(key, len(ops), digest("\n".join(ops).encode()), [op for op in ops if op.startswith("call")])
for k in (1556, 1557, 1586, 1636, 2528, 2589):
    bad = bytearray(body)
    bad[k] ^= 1
    try:
        assert paths(bad, start, calls, True, False) == expected
    except AssertionError:
        print("rejected", k)
    else:
        raise AssertionError(k)
