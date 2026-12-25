"""Compare symbolic effects at the two pct quote branches in linked writers."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from census import Image, SHA, VA, epoch, NAMES, arms, decode, bindings, trace, digest, pc

if not __debug__:
    raise RuntimeError("assertions required")


def transfer(body, base, reserve, escape, key, full, verbose=False):
    code = {i.address: i for i in decode(body)}
    # All values common at entry except the code address. Model distinct
    # caller spills, Vec header and Vec data under the valid-borrow contract.
    regs = {r: r for r in "rax rbx rbp rsi rdi rdx rcx r8 r9 r10 r11 r12 r13 r14 r15 rsp".split()}
    regs.update(r12="len", r15="vec")
    mem = {"qword ptr [r15]": "len" if full else "cap",
           "qword ptr [r15 + 8]": "buf", "qword ptr [r15 + 0x10]": "len",
           "qword ptr [rsp + 0x18]": "payload", "qword ptr [rsp + 0x10]": "serializer"}
    effects = []
    pos = 1080
    flags = None
    calls = 0

    def read(x):
        if x in regs:
            return regs[x]
        if x in mem:
            assert regs["r15"] == "vec" and regs["rsp"] == "rsp"
            return mem[x]
        return int(x, 0)

    for _ in range(40):
        i = code[pos]
        if verbose:
            print(hex(base+pos), pos, i.bytes.hex(), i.mnemonic, i.op_str)
        pos += i.size
        args = i.op_str.split(", ")
        if i.mnemonic == "mov":
            dst, src = args
            if dst in ("edx", "ecx", "r8d"):
                dst = {"edx": "rdx", "ecx": "rcx", "r8d": "r8"}[dst]
                assert 0 <= int(src, 0) < 2**32
            if dst in regs:
                regs[dst] = read(src)
            elif dst == "byte ptr [rax + r12]":
                effects.append(("store8", regs["rax"], regs["r12"], read(src)))
            else:
                assert dst == "qword ptr [r15 + 0x10]" and regs["r15"] == "vec"
                mem[dst] = read(src)
                effects.append(("length", mem[dst]))
        elif i.mnemonic == "inc":
            assert args == ["r12"]
            regs["r12"] = ("inc", regs["r12"])
            flags = None
        elif i.mnemonic == "cmp":
            flags = tuple(map(read, args))
        elif i.mnemonic == "je":
            if calls and effects[-1][0] == "escape":
                assert flags == ("escaped-cap", "escaped-len")
                assert (int(i.op_str, 16), pos) == ((2308, 1151) if base == VA else (2311, 1148))
                return effects, regs, mem, flags
            assert flags == (mem["qword ptr [r15]"], "len")
            if flags[0] == flags[1]:
                pos = int(i.op_str, 16)
        elif i.mnemonic == "jmp":
            pos = int(i.op_str, 16)
        elif i.mnemonic == "lea":
            assert i.bytes[:3].hex() == "488d35" and pc(body, base, pos-4) == key
            regs["rsi"] = "pct"
        else:
            assert i.mnemonic == "call" and i.bytes[0] == 232
            dst = pc(body, base, pos-4)
            if dst == reserve:
                assert full and not effects
                effects.append(("reserve", *(regs[r] for r in ("rdi", "rsi", "rdx", "rcx", "r8"))))
                state = "grown"
            else:
                assert dst == escape
                effects.append(("escape", regs["rdi"], regs["rsi"], regs["rdx"]))
                state = "escaped"
            calls += 1
            for r in "rax rdi rsi rdx rcx r8 r9 r10 r11".split():
                regs[r] = (state, r)
            for k, name in zip(list(mem)[:3], ("cap", "buf", "len")):
                mem[k] = state + "-" + name
            flags = None
    raise AssertionError("missing exit")


def check(body, base, dest, full, verbose=False):
    result = transfer(body, base, *dest, full, verbose)
    events, regs, _, _ = result
    prefix = "grown-" if full else ""
    expected = [("reserve", "vec", "len", 1, 1, 1)] if full else []
    expected += [("store8", prefix+"buf", prefix+"len", 34),
                 ("length", ("inc", prefix+"len")), ("escape", "vec", "pct", 3)]
    assert events == expected
    assert (regs["rbx"], regs["rbp"]) == ("payload", "serializer")
    return result


def destinations(rows):
    return tuple(int(next(r["function"] for r in rows if r.get("helper") == name), 16)
                 for name in ("do_reserve_and_handle", "format_escaped_str_contents")) + (
                     int(next(r["destination"] for r in rows if r.get("literal") == "pct"), 16),)


node = Image(Path("artifacts/node/115/hl-node"), SHA)
target = node.body(VA)
print(SHA, node.frames[VA], digest(target))
assert len(sys.argv) == 3 and Path(sys.argv[1]).resolve() != Path(sys.argv[2]).resolve()
for index, folder in enumerate(sys.argv[1:]):
    im, base, symbol, obj, rel = epoch.candidate(Path(folder)/"ordinary", NAMES[0])
    body = im.body(base)
    assert arms.compare(obj, body, rel)["relocation_qualified"]
    info = trace(target, body)
    left = bindings(node, VA, rel, True)
    right = bindings(im, base, rel, False, left)
    print(symbol, im.frames[base], digest(body), digest(obj), len(info["branches"]), len(rel))
    assert destinations(left)[:2] == (0x43bd910, 0x46708b0)
    if index:
        assert previous == (obj, body, rel)
    previous = obj, body, rel
    for full in (False, True):
        result = check(target, VA, destinations(left), full, not index and full)
        assert result == check(body, base, destinations(right), full, not index and full)
        print("full", full, result)

for source, start, rows, edits in [(target, VA, left, [1086, 1100, 1116, 1139, 1144, 2295]),
                                  (body, base, right, [1093, 1098, 2296, 1131])]:
    for offset in edits:
        bad = bytearray(source)
        bad[offset] ^= 1
        try:
            check(bytes(bad), start, destinations(rows), True)
        except (AssertionError, KeyError, ValueError):
            print("rejected", hex(start+offset), offset)
        else:
            raise AssertionError(offset)
print("PASS")
