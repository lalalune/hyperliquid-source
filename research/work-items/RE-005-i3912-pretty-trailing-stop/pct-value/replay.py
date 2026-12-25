"""Static dataflow through the pct separator, escaped value and four reserves."""
from itertools import product
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from census import Image, SHA, VA, epoch, NAMES, arms, decode, bindings, trace, digest, pc

if not __debug__:
    raise RuntimeError("assertions required")


def compare(body, base, refs, verbose=False):
    shift = 0 if base == VA else 3
    code = {i.address: i for i in decode(body)}
    start, stop = 1145-shift, 1280-shift
    cold = 2308+shift
    expected = {p for p in code if start <= p < stop or cold <= p < cold+147}
    helpers = {int(row["function"], 16): row["helper"] for row in refs if "helper" in row}
    if verbose:
        for p in sorted(expected):
            i = code[p]
            print(hex(base+p), p, i.bytes.hex(), i.mnemonic, i.op_str)
    covered = set()
    results = []
    for spare, extra, escaped, tail in product(range(6), (0, 4), (0, 9), (0, 1)):
        # Entry flags and rsi from pct-transfer. Model a moving allocation
        # on each reserve and an independently changed Vec after escaping.
        length, cap, buf = 17, 17+spare, 1000
        regs = dict(rsi=length, r15="vec", rbp="serializer", rbx="payload")
        flags = cap, length
        events = []
        p = start
        for _ in range(100):
            if p == stop:
                break
            assert p in expected
            covered.add(p)
            i = code[p]
            p += i.size
            op, arg = i.mnemonic, i.op_str
            if op in ("je", "jbe", "jmp"):
                if op == "jmp" or (flags[0] == flags[1] if op == "je" else flags[0] <= flags[1]):
                    p = int(arg, 16)
            elif op == "call":
                assert i.bytes[0] == 232 and regs["rdi"] == "vec"
                name = helpers[pc(body, base, p-4)]
                if name == "do_reserve_and_handle":
                    n = regs["rdx"]
                    assert regs["rsi"] == length and regs["rcx"] == regs["r8"] == 1
                    assert cap-length < n
                    events.append(("grow", length, n))
                    cap = length+n+extra
                    buf += 100
                else:
                    assert name == "format_escaped_str_contents"
                    assert (regs["rsi"], regs["rdx"]) == ("str", "size")
                    events.append(("escape", length))
                    length += escaped
                    cap, buf = length+tail, buf+100
                for reg in "rax rdi rsi rdx rcx r8 r9 r10 r11".split():
                    regs.pop(reg, None)
                flags = None
            elif op == "inc":
                regs[arg] += 1
                flags = None
            else:
                a, b = arg.split(", ")
                assert regs["r15"] == "vec" and regs["rbp"] == "serializer"
                mem = {"qword ptr [r15]": cap, "qword ptr [r15 + 8]": buf,
                       "qword ptr [r15 + 0x10]": length, "qword ptr [rbp]": "vec"}
                if regs["rbx"] == "payload":
                    mem.update({"qword ptr [rbx + 0x10]": "str", "qword ptr [rbx + 0x18]": "size"})
                values = regs | mem
                val = values[b] if b in values else int(b, 0)
                if op == "cmp":
                    flags = values[a], val
                elif op in ("sub", "add"):
                    regs[a] += val if op == "add" else -val
                    assert 0 <= regs[a] < 2**64
                    flags = None
                else:
                    assert op == "mov"
                    if a == "qword ptr [r15 + 0x10]":
                        assert val == length + len(events[-1][1])
                        length = val
                    elif a == "byte ptr [rbp + 0x20]":
                        assert val == 1
                        events.append(("done", length))
                    elif "[" in a:
                        ptr, idx, width = {"byte ptr [rax + rsi]": ("rax", "rsi", 1),
                                           "byte ptr [rcx + rax]": ("rcx", "rax", 1),
                                           "word ptr [rax + rsi]": ("rax", "rsi", 2)}[a]
                        assert (regs[ptr], regs[idx]) == (buf, length) and length+width <= cap
                        events.append((length, val.to_bytes(width, "little")))
                    else:
                        regs[{"edx": "rdx", "ecx": "rcx", "r8d": "r8"}.get(a, a)] = val
        assert p == stop
        want = []
        at, free = 17, spare
        for part in (b'"', b': ', b'"', None, b'"'):
            if part is None:
                want.append(("escape", at))
                at += escaped
                free = tail
                continue
            if free < len(part):
                want.append(("grow", at, len(part)))
                free = len(part)+extra
            want.append((at, part))
            free -= len(part)
            at += len(part)
        assert events == want + [("done", at)]
        results.append(events)
        if verbose and escaped == 9 and tail == 0 and extra == 0:
            print("spare", spare, events)
    assert covered == expected
    if verbose:
        print("cases", len(results), "instructions", len(covered), "of", len(expected))
    return results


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
    for lo, hi, delta in [(1145, 1280, -3), (2308, 2455, 3)]:
        diff = [k for k in range(lo, hi) if target[k] != body[k+delta]]
        print("aligned", lo, hi, "raw equal", hi-lo-len(diff), "differences", diff)
    if index:
        assert previous == (obj, body, rel)
    previous = obj, body, rel
    assert compare(target, VA, left, not index) == compare(body, base, right, not index)
for data, addr, rows, s in [(target, VA, left, 0), (body, base, right, 3)]:
    for k in [1146-s, 1175-s, 1190-s, 1203-s, 1207-s, 1244-s, 1275-s,
              2342+s, 2397+s, 2408+s, 2412+s]:
        bad = bytearray(data)
        bad[k] ^= 1
        try:
            compare(bytes(bad), addr, rows)
        except (AssertionError, KeyError, ValueError, TypeError, OverflowError):
            print("rejected", hex(addr+k), k)
        else:
            raise AssertionError(k)
print("PASS")
