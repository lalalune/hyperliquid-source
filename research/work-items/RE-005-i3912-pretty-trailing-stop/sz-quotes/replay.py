"""Follow sz across both quote reserves and the bound escape call, statically."""
import json
import sys
from collections import Counter
from pathlib import Path

parent = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(parent), str(parent/"escape-bindings")]
from census import Image, SHA, VA, NAMES, arms, bindings, caller, decode, digest, epoch, trace
from replay import check, escape

if not __debug__:
    raise RuntimeError("assertions required")

spans = [(504, 583), (1891, 1972)]


def chunks(data):
    return b"".join(data[a:b] for a, b in spans)


def escaped(data, tables):
    table, digits = tables
    start = 0
    for pos, c in enumerate(data):
        if not table[c]:
            continue
        if start < pos:
            yield data[start:pos]
        start = pos+1
        kind = table[c]
        if kind == 117:
            yield b"\\u00"+bytes([digits[c >> 4], digits[c & 15]])
        elif kind:
            yield bytes([92, kind])
    if start < len(data):
        yield data[start:]


def replay(im, base, refs, obj, rel):
    helper, _, tables, reserve = escape(im, base == VA)
    check(tables)
    body = im.body(base)
    code = {i.address: i for i in decode(body) if any(a <= i.address < b for a, b in spans)}
    fields = {r["offset"]: int(r["destination"], 16) for r in refs}
    placed = bytearray(obj)
    calls = {}
    for i in code.values():
        print(hex(base+i.address), i.address, i.bytes.hex(), i.mnemonic, i.op_str)
        if i.mnemonic == "call":
            k = i.address+1
            r, = [v for v in rel if v["offset"] == k]
            assert i.size == 5 and (r["kind"], r["width"], r["addend"]) == (4, 4, -4)
            calls[k] = fields[k]
            placed[k:k+4] = (fields[k]-base-k-4).to_bytes(4, "little", signed=True)
    assert calls == {547: helper, 1920: reserve, 1959: reserve}
    assert chunks(placed) == chunks(body)
    print("placed", len(chunks(body)), "calls", calls)
    bad = bytearray(body)
    for a, b in spans:
        for k in range(a, b):
            for bit in range(8):
                bad[k] ^= 1 << bit
                assert chunks(bad) != chunks(placed)
                bad[k] ^= 1 << bit
    print("bit controls rejected", 8*len(chunks(body)))
    samples = ["", "123.4500", '"\\/', "冰🧊", "".join(map(chr, range(32)))]
    samples.extend(map(chr, range(128)))
    seen = set()
    paths = Counter()
    for sample in samples:
        data = sample.encode()
        expected = json.dumps(sample, ensure_ascii=False).encode()
        for spare in range(len(expected)+2):
            for slack in [0, 2]:
                out = bytearray(b"prefix")
                cap = len(out)+spare
                ptr = 1000
                r = dict(r13="payload", rbx="serializer")
                p = 504
                flags = None
                quotes = []
                writes = []
                for _ in range(64):
                    if p == 583:
                        break
                    seen.add(p)
                    i = code[p]
                    p += i.size
                    op, args = i.mnemonic, i.op_str
                    if op in ("je", "jmp"):
                        if op == "jmp" or flags:
                            p = int(args, 16)
                        continue
                    if op == "call":
                        assert r["rdi"] == "vec"
                        if calls[p-4] == helper:
                            assert (r["rsi"], r["rdx"]) == ("slice", len(data))
                            assert writes == ["quote", "length"]
                            writes.append("escape")
                            for run in escaped(data, tables):
                                if len(out)+len(run) > cap:
                                    ptr += 1000
                                    cap = len(out)+len(run)+slack
                                out.extend(run)
                        else:
                            assert (r["rsi"], r["rdx"], r["rcx"], r["r8d"]) == (len(out), 1, 1, 1)
                            assert len(out) == cap
                            quotes.append(i.address)
                            ptr += 1000
                            cap += 1+slack
                        for name in "rdi rsi rdx rcx r8d rax".split():
                            r.pop(name, None)
                        flags = None
                        continue
                    if op == "inc":
                        r[args] += 1
                        continue
                    a, b = args.split(", ")
                    mem = {"qword ptr [r13 + 0x28]": "slice", "qword ptr [r13 + 0x30]": len(data),
                           "qword ptr [rbx]": "vec"}
                    if r.get("r14") == "vec":
                        mem.update({"qword ptr [r14]": cap, "qword ptr [r14 + 8]": ptr,
                                    "qword ptr [r14 + 0x10]": len(out)})
                    vals = mem | r
                    v = vals[b] if b in vals else int(b, 0)
                    if op == "cmp":
                        flags = vals[a] == v
                        continue
                    assert op == "mov"
                    if a in ("byte ptr [rcx + rax]", "byte ptr [rax + rsi]"):
                        x, y = ("rcx", "rax") if "rcx" in a else ("rax", "rsi")
                        assert (r[x], r[y]) == (ptr, len(out)) and len(out) < cap
                        writes.append("quote")
                        out.append(v)
                    elif a == "qword ptr [r14 + 0x10]":
                        assert v == len(out)
                        writes.append("length")
                    elif a == "byte ptr [rbx + 0x20]":
                        assert v == 1
                        writes.append("flag")
                    else:
                        r[{"ecx": "rcx", "edx": "rdx"}.get(a, a)] = v
                assert p == 583 and out == b"prefix"+expected
                assert writes == ["quote", "length", "escape", "quote", "length", "flag"]
                paths[tuple(quotes)] += 1
    assert seen == set(code) and len(paths) == 4
    print("instructions", len(seen), "cases", sum(paths.values()), "quote reserve sites", paths)


node = Image(Path("artifacts/node/115/hl-node"), SHA)
target = node.body(VA)
print(SHA, caller(node, VA, True))
assert len(sys.argv) == 3 and Path(sys.argv[1]).resolve() != Path(sys.argv[2]).resolve()
for index, folder in enumerate(sys.argv[1:]):
    im, base, symbol, obj, rel = epoch.candidate(Path(folder)/"ordinary", NAMES[0])
    body = im.body(base)
    assert arms.compare(obj, body, rel)["relocation_qualified"]
    trace(target, body)
    left = bindings(node, VA, rel, True)
    right = bindings(im, base, rel, False, left)
    print(symbol, digest(body), digest(obj))
    if index:
        assert previous == (obj, body, rel)
        continue
    previous = obj, body, rel
    replay(node, VA, left, obj, rel)
    replay(im, base, right, obj, rel)
    differing = [k for a, b in spans for k in range(a, b) if target[k] != body[k]]
    print("raw", len(chunks(body))-len(differing), "of", len(chunks(body)), differing)
print("PASS")
