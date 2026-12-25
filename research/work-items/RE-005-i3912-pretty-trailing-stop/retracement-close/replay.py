"""Static, bounded interpretation of the inline retracement end."""
import sys
from itertools import product
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from census import Image, SHA, VA, NAMES, arms, bindings, caller, decode, digest, epoch, trace

if not __debug__:
    raise RuntimeError("assertions required")


def check(body, base, refs, verbose=False):
    s = 0 if base == VA else 3
    ranges = [(1280-s, 1360), (1360, 1472), (2455+s, 2527+s), (2654+s, 2667+s)]
    code = {i.address: i for i in decode(body)}
    selected = {p for lo, hi in ranges for p in code if lo <= p < hi}
    fields = {row["offset"]: row for row in refs}
    for p, arg in [(944, "qword ptr [rsp + 0x18], r13"), (978, "qword ptr [rsp + 0x10], r14")]:
        assert (code[p].mnemonic, code[p].op_str) == ("mov", arg)
    if verbose:
        for p in sorted(selected | {944, 978}):
            i = code[p]
            print(hex(base+p), p, i.bytes.hex(), (i.mnemonic+" "+i.op_str).rstrip())
            if p+i.size-4 in fields:
                print(fields[p+i.size-4])
    seen, results = set(), []
    for depth, width, spare, slack in product(range(5), (0, 1, 3), range(8), (0, 2)):
        r = dict(rbp="ser", r15="vec")
        length, cap, buf = 17, 17+spare, 1000
        events = []
        flags = None
        p = 1280-s
        for _ in range(160):
            if p == 1472:
                assert (r["r13"], r["r14"]) == ("payload", "ser")
                break
            assert p in selected
            seen.add(p)
            i = code[p]
            p += i.size
            op, arg = i.mnemonic, i.op_str
            if op in ("je", "jne", "ja", "jmp"):
                if op == "jmp" or {"je": flags == 0, "jne": flags != 0, "ja": flags > 0}[op]:
                    p = int(arg, 16)
            elif op == "nop":
                continue
            elif op == "call":
                if arg == "r14":
                    assert r["r14"] == "memcpy" and r["rsi"] == "indent"
                    assert r["rdi"] == buf+length and length+r["rdx"] <= cap
                    events.append(("copy", length, r["rdx"]))
                else:
                    name = fields[p-4]["helper"]
                    if name == "panic_const_sub_overflow":
                        assert r["rdi"] == "location"
                        events.append(("panic",))
                        break
                    assert name == "do_reserve_and_handle"
                    assert (r["rdi"], r["rsi"], r["rcx"], r["r8"]) == ("vec", length, 1, 1)
                    events.append(("reserve", length, r["rdx"]))
                    cap = length+r["rdx"]+slack
                    buf += 100
                for k in "rax rcx rdx rsi rdi r8 r9 r10 r11".split():
                    r.pop(k, None)
                flags = None
            elif op in ("inc", "dec"):
                r[arg] += 1 if op == "inc" else -1
                flags = r[arg]
            else:
                a, b = arg.split(", ")
                mem = {"qword ptr [rsp + 0x18]": "payload", "qword ptr [rsp + 0x10]": "ser"}
                if r["rbp"] == "ser":
                    mem.update({"qword ptr [rbp]": "vec", "qword ptr [rbp + 8]": "indent",
                                "qword ptr [rbp + 0x10]": width, "qword ptr [rbp + 0x18]": depth})
                assert r["r15"] == "vec"
                mem.update({"qword ptr [r15]": cap, "qword ptr [r15 + 8]": buf,
                            "qword ptr [r15 + 0x10]": length})
                vals = mem | r
                if "rip" in b:
                    row = fields[p-4]
                    if op == "lea":
                        assert "line" in row
                        r[a] = "location"
                    else:
                        assert op == "mov"
                        r[a] = row["external"]
                    continue
                v = vals[b] if b in vals else int(b, 0)
                if op == "cmp":
                    flags = vals[a]-v
                elif op == "test":
                    flags = vals[a] & v
                elif op in ("add", "sub"):
                    r[a] += v if op == "add" else -v
                    flags = r[a]
                else:
                    assert op == "mov"
                    if a == "qword ptr [rbp + 0x18]":
                        assert r["rbp"] == "ser"
                        events.append(("depth", v))
                    elif a == "byte ptr [rax + r12]":
                        assert (r["rax"], r["r12"]) == (buf, length) and length < cap
                        events.append(("byte", length, v))
                    elif a == "qword ptr [r15 + 0x10]":
                        length = v
                        events.append(("len", v))
                    elif a == "byte ptr [r14 + 0x20]":
                        events.append(("flag", r["r14"], v))
                    else:
                        assert "[" not in a
                        r[{"edx": "rdx", "ecx": "rcx", "r8d": "r8"}.get(a, a)] = v
        else:
            raise AssertionError("loop")
        want = [("panic",)]
        if depth:
            want = [("depth", depth-1)]
            at, free = 17, spare
            for byte in [10] + [None]*(depth-1 if width else 0) + [125]:
                n = width if byte is None else 1
                if free < n:
                    want.append(("reserve", at, n))
                    free = n+slack
                want.append(("copy", at, n) if byte is None else ("byte", at, byte))
                at += n
                free -= n
                want.append(("len", at))
            want.append(("flag", "ser", 1))
        assert events == want, (depth, width, spare, slack, events)
        results.append(events)
        if verbose and width == 3 and spare == slack == 0:
            print(depth, events)
    assert seen == selected
    if verbose:
        print("cases", len(results), "instructions", len(seen))
    return results


def run():
    node = Image(Path("artifacts/node/115/hl-node"), SHA)
    target = node.body(VA)
    print(SHA, node.frames[VA], digest(target), caller(node, VA, True))
    assert len(sys.argv) == 3 and Path(sys.argv[1]).resolve() != Path(sys.argv[2]).resolve()
    for index, folder in enumerate(sys.argv[1:]):
        im, base, symbol, obj, rel = epoch.candidate(Path(folder)/"ordinary", NAMES[0])
        body = im.body(base)
        assert arms.compare(obj, body, rel)["relocation_qualified"]
        info = trace(target, body)
        left = bindings(node, VA, rel, True)
        right = bindings(im, base, rel, False, left)
        print(symbol, im.frames[base], digest(body), digest(obj), len(info["branches"]), len(rel))
        for lo, hi, delta in [(1280, 1358, -3), (1360, 1472, 0), (2455, 2527, 3), (2654, 2667, 3)]:
            diff = [k for k in range(lo, hi) if target[k] != body[k+delta]]
            print("aligned", lo, hi, "raw equal", hi-lo-len(diff), "differences", diff)
        if index:
            assert previous == (obj, body, rel)
        previous = obj, body, rel
        assert check(target, VA, left, not index) == check(body, base, right, not index)
    for data, addr, rows, s in [(target, VA, left, 0), (body, base, right, 3)]:
        for k in [948, 982, 1283-s, 1288-s, 1303-s, 1325-s, 1445, 1450, 1459, 1471,
                  2456+s, 2492+s, 2657+s, 2663+s]:
            bad = bytearray(data)
            bad[k] ^= 1
            try:
                # Reject changed call or data destinations before consuming bindings.
                assert all(data[j:j+4] == bad[j:j+4] for j in (row["offset"] for row in rows))
                check(bytes(bad), addr, rows)
            except (AssertionError, KeyError, ValueError, TypeError):
                print("rejected", hex(addr+k), k)
            else:
                raise AssertionError(k)
    print("PASS")


if __name__ == "__main__":
    run()
