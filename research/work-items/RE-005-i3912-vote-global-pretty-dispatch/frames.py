"""Compare call-frame rows and LSDA regions in the two VoteGlobal dispatchers."""
from bisect import bisect_left
from collections import Counter
from io import BytesIO

import capstone as cs


def reject(check):
    try:
        check()
    except AssertionError:
        return
    raise AssertionError("mutation survived")


def uleb(stream):
    value = 0
    for shift in range(0, 64, 7):
        byte, = stream.read(1)
        value |= (byte & 127) << shift
        if byte < 128:
            return value
    raise AssertionError("overlong integer")


def frame_rows(raw):
    stream = BytesIO(raw)
    stream.seek(21)
    rows = []
    pc = 0
    while op := stream.read(1):
        code = op[0]
        if code == 0:
            assert not any(stream.read())
            break
        if 64 <= code < 128:
            pc += code - 64
        elif code in (2, 3, 4):
            size = 1 << (code-2)
            increment = stream.read(size)
            assert len(increment) == size
            pc += int.from_bytes(increment, "little")
        else:
            assert code in (14, 46, 131, 142, 143), hex(code)
            rows.append([pc, code, uleb(stream)])
    return rows


def regions(raw):
    stream = BytesIO(raw)
    assert stream.read(2) == bytes.fromhex("ff9b")
    n = uleb(stream)
    assert n + stream.tell() + 1 == len(raw)
    assert stream.read(1) == b"\x01"
    size = uleb(stream)
    end = stream.tell() + size
    rows = []
    pc = 0
    while stream.tell() < end:
        start, length, pad, action = (uleb(stream) for _ in range(4))
        assert start == pc and length > 0
        pc += length
        rows.append([start, pc, pad, action])
    assert stream.tell() == end and stream.read() == bytes.fromhex("7f0000")
    return rows


def parse(record, which):
    frame = record["unwind"][which]
    side = record["node" if which == "target" else "candidate"]
    body = bytes.fromhex(side["body"])
    dis = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    dis.detail = True
    ins = {i.address: i for i in dis.disasm(body, 0)}
    calls = [i for i, inst in ins.items() if inst.mnemonic == "call"]
    rows = frame_rows(bytes.fromhex(frame["fde"]))
    spans = regions(bytes.fromhex(frame["lsda"]))
    return body, ins, calls, rows, spans


def describe(parsed):
    body, ins, calls, rows, spans = parsed
    assert len(calls) == 191 and len(rows) == 337 and len(spans) == 71
    assert spans[-1][1] == len(body)
    assert len({pad for _, _, pad, _ in spans if pad}) == 35
    assert all(i in ins for i, _, _ in rows)
    assert all(ins[i].size + i <= end for start, end, _, _ in spans
               for i in calls if start <= i < end)

    def point(i):
        if i == len(body):
            return [len(calls), 0, "end"]
        j = bisect_left(calls, i)
        return [j, (calls[j] if j < len(calls) else len(body)) - i, ins[i].mnemonic]

    indexed = []
    counts = Counter()
    for start, end, pad, action in spans:
        lo, hi = point(start), point(end)
        assert lo[0] < hi[0]
        counts[bool(pad), action] += hi[0] - lo[0]
        indexed.append([lo, hi, point(pad) if pad else None, action])
    assert counts == {(False, 0): 78, (True, 0): 79, (True, 1): 34}
    return indexed, [[point(i), op, value] for i, op, value in rows]


def compare_rows(left, right):
    spans, a = describe(left)
    others, b = describe(right)
    assert spans == others
    extra = []
    for j, ((p, op, x), (q, op2, y)) in enumerate(zip(a, b, strict=True)):
        assert (op, x) == (op2, y)
        if p == q:
            continue
        assert (op, x) == (46, 0)
        assert q == [p[0], p[1] + 3, p[2]]
        mov = right[1][right[2][q[0]] - 3]
        assert mov.mnemonic == "mov" and mov.size == 3
        assert mov.op_str in ("rdx, r14", "rcx, r14")
        extra.append([j, q[0], mov.op_str])
    assert len(extra) in (0, 1, 11)
    return extra


def verify(record, node, im, syms, projected=False, exact=False):
    left, right = [parse(record, w) for w in ("target", "candidate")]
    extra = compare_rows(left, right)
    assert len(extra) == (0 if exact else 1 if projected else 11)
    # Redirect a live cleanup region to the next valid pad. Counts stay fixed.
    spans = [row.copy() for row in right[4]]
    spans[1][2], spans[3][2] = spans[3][2], spans[1][2]
    reject(lambda: compare_rows(left, (*right[:4], spans)))
    rows = [row.copy() for row in right[3]]
    rows[0][2] += 8
    reject(lambda: compare_rows(left, (*right[:3], rows, right[4])))
    drops = {}
    for a, b in zip(left[4], right[4], strict=True):
        if not a[2] or a[3]:
            continue
        pair = []
        for side, parsed, pad in (("node", left, a[2]), ("candidate", right, b[2])):
            start = record[side]["frame"]["start"]
            i = parsed[1][pad + 8]
            assert i.mnemonic == "call" and i.bytes[0] == 0xe8
            pair.append((start + i.operands[0].imm) % (1 << 64))
        dst, src = pair
        kind = {0x46eba50: "Tuple", 0x46ebb20: "Struct"}[dst]
        assert "drop_in_place" in syms[src] and kind + "VariantAsMapValue" in syms[src]
        row = drops.setdefault(kind, [hex(dst), hex(src), len(node.body(dst)), len(im.body(src)), []])
        assert row[1] == hex(src)
        row[4].append([a[2], b[2]])
    print("337 CFI operations, extra argument moves", len(extra), "71 LSDA ranges, 191 calls")
    print("Cleanup pad counts", {k: len(v[4]) for k, v in drops.items()})
    print("Swapped cleanup pads and changed CFA offset rejected")
    return dict(extra_moves=extra, cleanup=drops,
                cfi=[left[3], right[3]], regions=[left[4], right[4]])
