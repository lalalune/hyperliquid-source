"""MIT. Static replay of the incoming #115 A2 reply from the dialer's read setup."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X

if not __debug__:
    raise RuntimeError("verification requires assertions")
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
N = 1 << 63
STATE, BODY, BLOB, BOX = (X.HEAP_BASE + i for i in (0, 0x2000, 0x5000, 0x6000))
SP = X.STACK_TOP - 0x2000
OUT = SP + 0x370
COPY = 0xf0001000
SLOTS = {0x64df598: 0x6355900, 0x64df480: 0x6355830, 0x64df4a0: 0x635de30,
         0x64e7f70: 0x5822490, 0x64e7f78: 0x5822700, 0x64e6c38: 0x58225c0,
         0x64e6c40: 0x5822700, 0x64e7f80: 0x5822710, 0x64e7f88: 0x5822700}
REAL = {0x5860cd0, 0x4e483d0, 0x5821aa0, 0x582b520, 0x4e05c10, 0x5968840,
        0x5821150, 0x5821250, 0x5821340, 0x58214b0, 0x5822490, 0x58225c0,
        0x5822700, 0x5822710, 0x5c84210}


def u(n):
    if n < 251:
        return bytes([n])
    k = 2 if n < 65536 else 4 if n < 2**32 else 8
    return bytes([{2: 251, 4: 252, 8: 253}[k]]) + n.to_bytes(k, "little")


def fixtures():
    # name, send_abci, body, optional replacement for the decoder limit only
    triple = b'\1' + u(2**64-1) + u(0x123456789abcdef0) + u(65536)
    yield "triple", 0, triple + b"tail", None
    yield "triple-state", 1, triple, None
    for i in range(len(triple)):
        yield f"cut-triple-{i}", 0, triple[:i], None
    for i in (0, 1, 10, 19):
        yield f"type-triple-{i}", 0, triple[:i] + b'\xff' + triple[i+1:], None
    yield "bad-outer", 0, u(256), None
    yield "overflow-length", 1, b'\0' + u(2**64-1), None
    yield "short-blob", 0, b'\0' + u(988) + b'a', None
    yield "limit-first", 0, b'\0' + u(989) + b'a', None
    pairs = [(250, 251), (65535, 65536), (2**32, 2**64-1)]
    rows = [u(a) + u(b) + bytes((j*17 + i*59 + j//256) % 256 for j in range(2048))
            for i, (a, b) in enumerate(pairs)]
    blob = bytes(range(251))
    fields = [b'\0', u(len(blob)), blob, u(0x8877665544332211), b'\2']
    raw = b''.join(fields + rows)
    yield "fixed", 1, raw, None
    yield "suffix", 1, raw + b'\0\xff\x01', None
    yield "empty-blob", 1, b'\0\0\x07\2' + b''.join(rows), None
    yield "wide-tags", 1, b'\xfb\0\0\0\x07\xfc\2\0\0\0' + b''.join(rows), None
    # Hold the invalid marker constant. Only vary available lookahead.
    for p in (1, 255, 265):
        for n in (8, 9):
            yield f"lookahead-{p}-{n}", 1, raw[:p] + b'\xfe' + bytes(n-1), None
    yield "bad-nested", 1, b''.join(fields[:-1]) + u(65536), None
    yield "empty-fail", 1, b'\0\0\1\2', None
    starts = [0, 1, 4, 255, 264]
    off = sum(map(len, fields))
    for (a, b), row in zip(pairs, rows):
        starts.extend([off, off + len(u(a)), off + len(row) - 2048])
        off += len(row)
    for i in sorted({p+d for p in starts+[len(raw)] for d in (-1, 0, 1) if 0 <= p+d < len(raw)}):
        yield f"cut-fixed-{i}", 1, raw[:i], None
    for i in (1, 3, 4, 5, 6, 8, 9, 11, 12):
        p = starts[i]
        yield f"type-fixed-{p}", 1, raw[:p] + b'\xfe' + raw[p+1:], None
    charged = 0
    for cost in [4, 8, len(blob), 8, 4] + [8, 8, 2048]*3:
        charged += cost
        for limit in [charged-1, charged]:
            yield f"budget-{limit}", 1, raw, limit


def describe(mem, ok, live):
    q = lambda offset: mem.read(OUT + offset, 8)
    tag = q(0)
    if not ok:
        assert tag == N+5
        assert set(live) <= {BODY}, "error cleanup"
        e = mem.read(OUT+8, 1)
        if e == 0:
            return f"short/{q(16)}"
        if e == 3:
            return f"integer/{mem.read(OUT+9,1)}/{mem.read(OUT+10,1)}"
        if e == 5:
            name = mem.bytes_at(q(16), q(24)).decode()
            kind, lo, hi = struct.unpack('<QII', mem.bytes_at(q(32), 16))
            assert kind == 0
            return f"variant/{name}/{mem.read(OUT+12,4)}/{lo}/{hi}"
        return {1: "length", 2: "limit"}[e]
    if tag == N:
        assert not live
        return f"triple/{q(24)}/{q(8)}/{q(16)}"
    assert tag == q(16) and q(8) == (BLOB if tag else 1)
    assert q(24) == N+3 and q(32) == BOX
    assert live == ({BOX: 6192, BLOB: tag} if tag else {BOX: 6192})
    blob = mem.bytes_at(BLOB, tag).hex()
    return f"fixed/{q(152)}/{blob}/" + mem.bytes_at(BOX, 6192).hex()


def replay(m, case):
    name, state, raw, override = case
    mem = m.memory
    mem.reset(0x8000)
    mem.put_bytes(BODY, raw)
    mem.write(STATE+0xc08, 1, state)
    mem.write(STATE+0xc0b, 1, 0)
    r = m.regs = [X.POISON]*16
    r[X.RSP], r[X.R13] = SP, STATE
    events, live = [], {}
    limit = 4000000000 if state else 1000

    def frame(_):
        assert r[X.RDI] == OUT and r[X.RSI] == STATE+0xc48
        assert mem.read(STATE+0xc68, 8) == limit and len(raw) <= limit, "frame limit"
        mem.put_bytes(OUT, struct.pack('<QQQ', len(raw), BODY, len(raw)))
        if raw:
            live[BODY] = len(raw)
        r[X.RAX] = OUT

    def clock(_):
        r[X.RAX], r[X.RDX], m.keep_rdx = 1, 0, True

    def scheduler(_):
        assert mem.read(r[X.RDI], 1) == 0
        r[X.RAX] = 0

    def copy(_):
        dst, src, size = r[X.RDI], r[X.RSI], r[X.RDX]
        if size:
            mem.copy(dst, src, size)
        r[X.RAX] = dst

    def allocate(ptr, size):
        assert ptr not in live and 0 < size <= (0x1000 if ptr == BLOB else 6192)
        events.append(('blob+' if ptr == BLOB else 'box+') + str(size))
        live[ptr] = size
        if ptr == BLOB:
            mem.put_bytes(ptr, bytes(size))
        r[X.RAX] = ptr

    def release(_):
        ptr = r[X.RDI]
        assert live.pop(ptr) == r[X.RSI] and r[X.RDX] == 0
        events.append({BODY: 'frame-', BLOB: 'blob-'}[ptr])
        mem.put_bytes(ptr, b'\xdd'*r[X.RSI])

    m.calls = {0x5ab4390: frame, 0x5c842e0: clock, 0x5a9cac0: scheduler}
    m.slots = {COPY: copy, 0x635de30: release, 0x6355830: lambda _: allocate(BOX, r[X.RDI]),
               0x6355900: lambda _: allocate(BLOB, r[X.RDI]*r[X.RSI])}
    # Enter an internal block with a synthetic active frame. Step until the
    # reconstructed success object or forwarded error is available to the dialer.
    pc = 0x5a66b4c
    for _ in range(10000):
        sp = r[X.RSP]
        if pc == 0x5a66d03:
            assert mem.read(STATE+0xc40, 8) == limit and mem.read(STATE+0xe90, 1) == state
            if override is not None:
                limit = override
                mem.write(STATE+0xc40, 8, limit)
        if pc in (0x4e484a1, 0x4e48516):
            assert pc == (0x4e48516 if state else 0x4e484a1), "selector"
            assert (r[X.RSI], r[X.RDX], r[X.RCX], r[X.R8]) == (BODY, len(raw), 1, limit)
            dest = r[X.RDI]
        if pc == 0x5821d12:
            addr, left, charge = struct.unpack('<3Q', mem.bytes_at(sp+0x28, 24))
            used = len(raw)-left
            assert 0 <= used <= len(raw) and addr == BODY + used
            ok = mem.read(dest, 8) != N+5
            if ok:
                assert mem.read(dest+160, 8) == used, "consumed"
            result = mem.bytes_at(dest, 160 if ok else 40)
        if pc == 0x5860d2a:
            assert mem.read(sp+0xc8+160, 8) == int(ok)
            if ok:
                assert mem.read(sp+0xc8+168, 8) == used
        if pc == 0x5a66d37:
            assert mem.bytes_at(OUT, len(result)) == result, "timed copy"
            assert mem.read(OUT+160, 8) == X.POISON, "wrapper width"
        if pc in (0x5a678a1, 0x5a66d82):
            assert sp == SP and ok == (pc == 0x5a678a1)
            if ok:
                assert mem.bytes_at(OUT, 160) == result, "caller copy"
                assert mem.read(STATE+0xe91, 1) == 1 and BODY not in live
            else:
                assert r[X.RDI] == SP+0x120 and mem.bytes_at(SP+0x120, 32) == result[8:]
            value = describe(mem, ok, live)
            return f"{used} {charge} {value}", events, hex(pc), result.hex()
        if pc not in m.cache:
            m.cache[pc] = X.decode(m.read_code, pc)
        pc = m.step(m.cache[pc])
    raise RuntimeError(f"step limit on {name}")


def machine(img, patches=None):
    m = X.Machine(img, patches)
    m.real = REAL
    m.memory.statics = {**SLOTS, 0x64df508: COPY, 0x64f01d8: 0}
    return m


def evidence(m):
    img = m.image
    # Only the three relevant shards. Pin a subset of already registered FDEs.
    owners = {0x5821aa0, 0x582b520, 0x4e05c10, 0x5968840, 0x4e483d0, 0x5860cd0}
    registry = {}
    for shard in ("fp-serialization", "fp-transport", "transport-p01"):
        path = ROOT / f"research/byte-windows/{shard}.json"
        for w in json.loads(path.read_bytes())["windows"]:
            a = w["start"]
            if a in owners:
                assert img.exact_fde(a) == (a, w["end"]) and w["target"] == "node115"
                assert sha256(m.read_code(a, w["end"]-a)).hexdigest() == w["target_body_sha256"]
                registry[a] = w["id"]
    assert registry.keys() == owners
    counts = Counter(img.fde(pc) for pc in m.cache)
    assert {a for a, _ in counts} == REAL | {0x5a64aa0}
    fdes = ["start\tend_exclusive\tfile_offset\tdistinct_pc\tsha256\tselected_registration"]
    for (a, b), n in sorted(counts.items()):
        h = sha256(m.read_code(a, b-a)).hexdigest()
        fdes.append(f"{a:#x}\t{b:#x}\t{img.offset(a):#x}\t{n}\t{h}\t{registry.get(a,'-')}")
    calls = {0x5a66c2e: 0x5ab4390, 0x5a66d32: 0x5860cd0, 0x5860d25: 0x4e483d0,
             0x4e484a1: 0x5821aa0, 0x4e48516: 0x5821aa0, 0x5821dd9: 0x582b520,
             0x582b576: 0x4e05c10, 0x59688a2: 0x58214b0,
             **dict.fromkeys((0x4e05c56, 0x4e05ca0, 0x4e05ce5), 0x5968840)}
    for site, target in calls.items():
        raw = m.read_code(site, 5)
        assert raw[0] == 0xe8 and site+5+int.from_bytes(raw[1:], 'little', signed=True) == target
        assert m.cache[site].target == target
        img.exact_fde(target)
    # Preserve every visited instruction byte, grouped by contiguous runs.
    spans = []
    for pc, ins in sorted(m.cache.items()):
        assert ins.next <= img.fde(pc)[1]
        if spans and spans[-1][1] == pc and img.fde(spans[-1][0]) == img.fde(pc):
            spans[-1][1] = ins.next
        else:
            spans.append([pc, ins.next])
    code = ["start\tend_exclusive\tbytes"] + [
        f"{a:#x}\t{b:#x}\t{m.read_code(a,b-a).hex()}" for a,b in spans]
    return {"fdes.tsv": fdes, "native.tsv": code}, calls


def bindings(img):
    rel = {s: (k,a,i) for s,k,a,i in img.relocations() if s in SLOTS or s == 0x64df508}
    for slot, dest in SLOTS.items():
        assert rel[slot] == (8, dest, 0)
    assert rel[0x64df508] == (6, 0, 7)
    sym = img.named['.dynsym']['offset'] + 7*24
    off = img.named['.dynstr']['offset'] + struct.unpack_from('<I', img.blob, sym)[0]
    assert img.blob[off:off+7] == b'memcpy\0'
    return {hex(s): [k,hex(a),i] for s,(k,a,i) in rel.items()}


def controls(img, case, ref):
    # Single-byte changes only in the interpreter's instruction view.
    checks = [
        (0x5a66b68, 0x28, 0x29, "frame limit"),
        (0x4e483e7, 0x84, 0x85, "selector"),
        (0x5821d0e, 0xa0, 0xa8, "consumed"),
        (0x5860d89, 0xa0, 0x98, "timed copy"),
        (0x5a66daa, 0x90, 0x88, "caller copy"),
        (0x5821ce9, 0xd8, 0xd0, "Rust mismatch"),
    ]
    if case[0] == "bad-nested":
        checks = [(0x5821e12, 0x75, 0x74, "error cleanup")]
    out = []
    for va, before, after, expected in checks:
        assert img.blob[img.offset(va)] == before, hex(va)
        changed = machine(img, {va: after})
        try:
            result = replay(changed, case)[0]
            assert result == ref, "Rust mismatch"
        except AssertionError as e:
            assert str(e) == expected, (hex(va), str(e))
        else:
            raise AssertionError(f"undetected control {va:#x}")
        out.append([case[0], hex(va), hex(before), hex(after), expected])
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('probe', type=Path)
    parser.add_argument('--record', action='store_true')
    args = parser.parse_args()
    img = X.load_image(expected=DIGEST)
    rel = bindings(img)
    m = machine(img)
    cases = list(fixtures())
    inputs = ''.join(f"{limit if limit is not None else (4000000000 if s else 1000)} {raw.hex()}\n"
                     for _, s, raw, limit in cases)
    rust = subprocess.check_output([args.probe.resolve()], input=inputs, text=True).splitlines()
    rows = ["case\tstate\tlimit_override\tbytes\twire_sha256\tused\tcharge\tresult\tevents\tstop\tdecoder_output_hex"]
    outcomes = Counter()
    mutations = []
    for case, ref in zip(cases, rust, strict=True):
        name, state, raw, override = case
        actual, events, stop, result = replay(m, case)
        assert actual == ref, (name, actual[:90], ref[:90])
        used, charge, value = actual.split()
        kind = value.split('/')[0]
        outcomes[kind] += 1
        if kind == 'fixed':
            _, word, blob, box = value.split('/')
            value = f"fixed/{word}/{sha256(bytes.fromhex(blob)).hexdigest()}/{sha256(bytes.fromhex(box)).hexdigest()}"
        if name in ("fixed", "bad-nested"):
            mutations.extend(controls(img, case, ref))
        rows.append('\t'.join(map(str, (name, state, override if override is not None else '-',
                         len(raw), sha256(raw).hexdigest(), used, charge, value, ','.join(events) or '-', stop, result))))
    files, calls = evidence(m)
    files["vectors.tsv"] = rows
    stats = dict(sha256=DIGEST, cases=len(cases), matched=len(rust), results=dict(outcomes),
                 limit_overrides=sum(c[3] is not None for c in cases), distinct_pc=len(m.cache),
                 fdes=len(files["fdes.tsv"])-1, calls={hex(k):hex(v) for k,v in calls.items()},
                 relocations=rel, controls=mutations)
    files["results.json"] = [json.dumps(stats, sort_keys=True, indent=2)]
    for name, lines in files.items():
        data = ('\n'.join(lines)+'\n').encode()
        if args.record:
            (HERE/name).write_bytes(data)
        else:
            assert (HERE/name).read_bytes() == data, f"stale {name}"
    print(HERE.name, DIGEST)
    print(f"{len(rust)}/{len(cases)} Rust matches, {len(mutations)} controls detected, "
          f"{len(m.cache)} distinct PCs, {stats['fdes']} FDEs, {len(calls)} checked E8 sites")
    print(dict(outcomes), "recorded" if args.record else "records identical")


if __name__ == '__main__':
    main()
