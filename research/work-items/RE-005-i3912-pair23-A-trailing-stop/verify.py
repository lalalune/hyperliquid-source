"""Compare tagged trailingStop writers by bounded offline instruction interpretation."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

if not __debug__:
    raise RuntimeError("assertions required")
sys.path.insert(0, str(Path("tools").resolve()))
import x86_115 as x

HERE = Path(__file__).resolve().parent
REF = Path("research/work-items/RE-005-node115-m-action-wire-a")
DISPATCH, BODY = 0x36AEF70, 0x46D4190
ENDS = {
    DISPATCH: 0x36B1562, BODY: 0x46D4BFB, 0x471BA50: 0x471BD60,
    0x4713BA0: 0x4713DA8, 0x46EF430: 0x46EF571, 0x46708B0: 0x4670AD8,
    0x4598B80: 0x4598F51, 0x4719120: 0x471926A,
}
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
MEMCPY = 0x64DF508
RESERVE = 0x43BD910
ESCAPES = {0x64E13D8: 0x946DCC, 0x64E13E0: 0x946ECC}
ACTION, SER, VEC = (x.HEAP_BASE + p for p in (0, 0x200, 0x300))


def image115():
    blob = x.BINARY.read_bytes()
    assert sha256(blob).hexdigest() == SHA
    im = x.Image(blob)
    for start, end in ENDS.items():
        assert im.exact_fde(start) == (start, end)
    assert im.exact_fde(RESERVE) == (RESERVE, 0x43BD99E)
    assert all(im.relative()[k] == v for k, v in ESCAPES.items())
    assert any(slot == MEMCPY and kind == 6 for slot, kind, _, _ in im.relocations())
    assert im.relative()[0x64DF520] == 0x1681DA0
    off = im.offset(0x799DEC + 89 * 4)
    assert 0x799DEC + struct.unpack_from("<i", im.blob, off)[0] == 0x36b14f9
    return im


def memcpy(m):
    dst, src, n = (m.regs[r] for r in (x.RDI, x.RSI, x.RDX))
    if n:
        m.memory.copy(dst, src, n)
    m.regs[x.RAX] = dst


def run(m, case, capacity, poison=0xa5):
    asset, buy, size, reduce, kind, value, price, indent, depth, prefix = case
    mem = m.memory
    m.seen.clear()
    m.steps = 0
    mem.heap[:0x10000] = bytes([poison]) * 0x10000
    mem.stack[:] = bytes([poison]) * x.STACK_SIZE
    cur = x.HEAP_BASE + 0x400
    grows = []

    def alloc(data, n=None):
        nonlocal cur
        n = len(data) if n is None else n
        assert len(data) <= n
        if not n:
            return 1
        addr = cur
        cur += (n + 7) & ~7
        assert cur <= x.HEAP_BASE + 0x10000
        mem.put_bytes(addr, data)
        return addr

    def reserve(vm):
        vec, length, extra, align, width = (
            vm.regs[r] for r in (x.RDI, x.RSI, x.RDX, x.RCX, x.R8))
        assert (vec, align, width) == (VEC, 1, 1)
        cap, ptr, actual = (mem.read(VEC + n, 8) for n in (0, 8, 16))
        assert actual == length <= cap < length + extra
        grows.append((length, extra))
        need = max(length + extra, cap * 2, 8)
        data = mem.bytes_at(ptr, length) if length else b""
        mem.write(VEC, 8, need)
        mem.write(VEC + 8, 8, alloc(data, need))

    def string(at, v):
        if v is None:
            mem.write(at, 8, 1 << 63)
        else:
            mem.put_bytes(at, struct.pack("<QQQ", len(v), alloc(v), len(v)))

    m.calls = {RESERVE: reserve}
    def overflow(vm):
        assert vm.regs[x.RDI] == 0x6493878
        raise x.Panicked("indent overflow")

    mem.statics[0x64DF520] = 0x1681DA0
    m.slots = {x.MARK_BASE: memcpy, 0x1681DA0: overflow}
    m.real = frozenset(ENDS)
    mem.statics.update(ESCAPES)
    mem.statics[MEMCPY] = x.MARK_BASE
    mem.write(ACTION, 8, 0xdf)
    pay = ACTION + 8
    mem.write(pay, 1, kind)
    string(pay + 8, value)
    string(pay + 0x20, size)
    string(pay + 0x38, price)
    mem.put_bytes(pay + 0x50, struct.pack("<IBB", asset, buy, reduce))
    mem.put_bytes(VEC, struct.pack("<QQQ", capacity, alloc(prefix, capacity), len(prefix)))
    mem.put_bytes(SER, struct.pack("<QQQQB", VEC, alloc(indent), len(indent), depth, 0))
    assert m.run(DISPATCH, {x.RDI: ACTION, x.RSI: SER}) == 0
    assert {DISPATCH, 0x36B1558, m.entry, 0x471BA50, 0x4719120} <= m.seen
    assert (0x4598B80 in m.seen) == bool(kind)
    assert mem.read(SER + 0x18, 8) == depth and mem.read(SER + 0x20, 1) == 1
    ptr, length = (mem.read(VEC + n, 8) for n in (8, 16))
    assert length <= mem.read(VEC, 8)
    data = mem.bytes_at(ptr, length)
    assert data.startswith(prefix)
    return data, grows


class Probe(x.Machine):
    """Compare the existing Rust object in a separate instruction address space."""
    entry = BODY

    def __init__(self, im, candidate=False, patches=None):
        super().__init__(im, patches=patches)
        if not candidate:
            return
        self.entry = 0x70000000
        assert self.entry > max(s["address"] + s["size"] for s in im.mapped)
        record = (REF / "comparison.json").read_bytes()
        raw = (REF / "body.bin").read_bytes()
        assert sha256(record).hexdigest() == "9a2f8bad59ba6282be90384596885d8502cd16e3f7f280e423961a1fcda5e9e0"
        assert sha256(raw).hexdigest() == "e2de40f5e580f01a653ed1e3106e63ee9d9f34cd5b85cb3108f761dfb6a501b2"
        ref = json.loads(record)
        assert SHA == ref["target_sha256"]
        self.code = bytearray(raw)
        pos = im.offset(BODY)
        target = im.blob[pos:pos + ENDS[BODY] - BODY]
        assert sha256(target).hexdigest() == "04816dcb5b110b69011e539ff5feafe272836f72eac25a1b334ced73a0554b50"
        diff = [i for i, (a, b) in enumerate(zip(target, raw, strict=True)) if a != b]
        assert diff == ref["raw_difference_offsets"]
        assert len(raw) - len(diff) == 1534
        offsets = {r: l for l, r in ref["shifted_operands"]}
        assert len(offsets) == 25 and len(ref["object_relocations"]) == 61
        bindings = {
            "serialize_struct": 0x471BA50, "serialize_key": 0x4713BA0,
            "digits": 0x46EF430, "format_escaped_str_contents": 0x46708B0,
            "px7variant": 0x4598B80, "SerializeStruct$GT$3end": 0x4719120,
            "memcpy": MEMCPY, "do_reserve_and_handle": RESERVE,
            "syntax": 0x64E0B08, "5panic": 0x64DF730,
            "panic_const_add_overflow": 0x64DF520, "panic_const_sub_overflow": 0x64DF848,
        }
        for row in ref["object_relocations"]:
            at = row["offset"]
            old = offsets.get(at, at)
            assert row["addend"] == -4 and row["width"] == 4 and raw[at:at+4] == bytes(4)
            dest = BODY + old + 4 + struct.unpack_from("<i", target, old)[0]
            if row["kind"] == 2:
                assert row["symbol"].startswith((".rodata.", ".data.rel.ro."))
            else:
                assert row["kind"] in (4, 9)
                assert [v for k, v in bindings.items() if k in row["symbol"]] == [dest]
            # Use the same helper/data bindings only in the Python decoder.
            struct.pack_into("<i", self.code, at, dest - (self.entry + at + 4))

    def step(self, row):
        pc = super().step(row)
        if row.va == 0x36B1558:
            assert row.target == pc == BODY
            return self.entry
        return pc

    def read_code(self, va, count):
        if va >= 0x70000000:
            offset = va - self.entry
            assert 0 <= offset < len(self.code)
            return self.code[offset:offset+count]
        return super().read_code(va, count)


def cases():
    controls = bytes(range(32)) + b'"/\\' + "β🦀".encode()
    for kind in range(2):
        for n, asset in enumerate((0, 9, 10, 99, 100, 9999, 10000, 4294967295)):
            yield (asset, n & 1, (b"", b"0.001", controls)[n % 3], (n >> 1) & 1,
                   kind, (b"0", controls, b"1234", b"")[n % 4],
                   (None, b"", b"23.001", controls)[(n + kind) % 4],
                   (b"  ", b"\t", b"", b"    ")[(n // 2) % 4],
                   (n // 2) % 3, (b"", b"prefix")[n % 2])


def row(case, output):
    if len(case) != 9:
        raise ValueError('case must have 9 fields, got %d' % len(case))
    parts = [p.hex() if isinstance(p, bytes) else "-" if p is None else str(p)
             for p in (*case, output)]
    return "\t".join(parts) + "\n"


def compare(im):
    node, obj = Probe(im), Probe(im, True)
    lines, results = [], []
    trace = ["case\tcapacity\tpoison\tnode_steps\trust_steps\treserve_length_additional_pairs\n"]

    def record(case_id, cap, fill, sizes):
        growth = " ".join(f"{n}+{extra}" for n, extra in sizes)
        trace.append(f"{case_id}\t{cap}\t{fill:02x}\t{node.steps}\t{obj.steps}\t{growth}\n")
    total, growth = 0, 0
    visited = set()
    checks = set()
    for num, case in enumerate(cases()):
        floor = len(case[-1])
        output, _ = run(node, case, floor)
        lines.append(row(case, output))
        # Exhaust all capacities for one pct/null and one px/present.
        caps = {floor, len(output) - 1, len(output), len(output) + 1}
        full = num in (0, 8)
        if num == 1:
            caps.add(output.index(b'"isBuy": ') + len(b'"isBuy": '))
        if full:
            caps.update(range(floor, len(output) + 1))
        for cap in sorted(caps):
            expect = run(node, case, cap)
            assert expect[0] == output
            assert run(obj, case, cap) == expect
            record(num, cap, 0xa5, expect[1])
            visited.update(node.seen)
            total += 1
            growth += len(expect[1])
            if 0x46D4A73 in node.seen:
                checks.add("pct_quote_grow")
            if 0x46D45C8 in node.seen and 0x46D4A73 not in node.seen:
                checks.add("pct_quote_room")
            if 0x46D47A4 in node.seen:
                checks.add("absent")
            if 0x46D47CC in node.seen:
                checks.add("present")
            if cap == floor:
                for poison in [0, 0xcc]:
                    assert run(node, case, cap, poison) == expect
                    assert run(obj, case, cap, poison) == expect
                    record(num, cap, poison, expect[1])
        results.append(dict(id=num, capacity_count=len(caps), sweep=full,
                            output_bytes=len(output), output_sha256=sha256(output).hexdigest()))
    assert len(checks) == 4
    overflow_rows = []
    for kind in (0, 1):
        for depth in (2**64 - 1, 2**64 - 2):
            case = (0, 0, b"", 0, kind, b"0", None, b"", depth, b"")
            errors = []
            for vm in (node, obj):
                try:
                    run(vm, case, 0)
                except x.Panicked as e:
                    assert str(e) == "indent overflow"
                    mem = vm.memory
                    n = mem.read(VEC + 16, 8)
                    buf = mem.bytes_at(mem.read(VEC + 8, 8), n) if n else b""
                    errors.append(dict(kind=kind, initial_depth=depth, prefix_hex=buf.hex(),
                                       final_depth=mem.read(SER + 0x18, 8),
                                       has_value=mem.read(SER + 0x20, 1)))
                else:
                    raise AssertionError("expected indentation failure")
            assert errors[0] == errors[1]
            overflow_rows.append(errors[0])
            visited.update(node.seen)
    assert 0x46D49A7 in visited and 0x46D4BE8 in visited
    rows = x.decode_range(im, BODY, ENDS[BODY])
    assert {pc for pc in visited if BODY <= pc < ENDS[BODY]} <= {r.va for r in rows}
    missing = [hex(r.va) for r in rows if r.va not in visited]
    mutants = {}
    # Test the power of the comparisons with non-structural single-byte changes.
    for va, old, new in ((0x46D47C2, 0x6e, 0x4e), (0x46D45DC, 0x22, 0x27),
                         (0x46D42E5, 0x74, 0x75), (0x46D442F, 0x74, 0x75)):
        assert im.blob[im.offset(va)] == old, hex(va)
        bad = Probe(im, patches={va: new})
        case = next(cases())
        data, _ = run(bad, case, 0)
        good, _ = run(node, case, 0)
        assert data != good
        mutants[hex(va)] = dict(old=hex(old), new=hex(new), sha256=sha256(data).hexdigest())
    vectors = "".join(lines).encode()
    report = dict(target=SHA, source_body="RE-005-node115-m-action-wire-a/body.bin",
                  raw_equal=1534, body_length=2667, references=61, shifted=25,
                  vectors_sha256=sha256(vectors).hexdigest(), cases=results,
                  capacity_pairs=total, growth_calls_per_side=growth, extra_poison_pairs=2*len(lines),
                  overflows=overflow_rows, mutations=mutants, comparisons=sorted(checks),
                  body_decoded=len(rows), body_seen=len(rows)-len(missing), body_unseen=missing,
                  fdes={hex(k): hex(v) for k, v in ENDS.items()})
    return {"vectors.tsv": vectors, "pairs.tsv": "".join(trace).encode(),
            "report.json": (json.dumps(report, indent=2) + "\n").encode()}


if __name__ == "__main__":
    assert sys.argv[1:] in ([], ["--record"])
    print("RE-005-i3912-pair23-A-trailing-stop", SHA)
    for name, data in compare(image115()).items():
        if sys.argv[1:]:
            (HERE / name).write_bytes(data)
        assert (HERE / name).read_bytes() == data
        print(name, sha256(data).hexdigest())
