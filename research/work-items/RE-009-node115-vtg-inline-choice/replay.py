"""Read the #115 VTG dispatch and collector as data. Emit no executable code."""
import hashlib
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PREV = HERE.parent / "RE-009-node115-vtg-p-variants"
sys.path[:0] = [str(ROOT / "tools"), str(PREV)]
for component in ("vtg-record-root", "hash-signature-tracker-root", "tracker-map-traversal"):
    sys.path.append(str(HERE.parent / ("RE-009-node115-" + component)))
import x86_115 as X
import emulate_p as P
import p_reference as R

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
E = P.E
HIGH = 1 << 63
DESCRIPTORS = {
    0x6488660, 0x648E5B0, 0x648E670, 0x648E698, 0x648E8A0, 0x648ECB0,
    0x648EE40, 0x648F608, 0x648F680, 0x648F6A8, 0x648F6F8, 0x648F720,
    0x648F748, 0x648F7C0, 0x648F7E8, 0x648F810, 0x6491530, 0x64938C0,
    0x6493960, 0x6493988, 0x64939B0, 0x64939D8, 0x6493F88,
}
OTHER = {
    0x141B3C0, 0x141B9B0, 0x41AD9A0, 0x41ADC70, 0x41AE280, 0x41AED60,
    0x41AF100, 0x41AF940, 0x41B0670, 0x41C70D0,
}
class Collector(P.PCollector):
    def __init__(self, image):
        super().__init__(image)
        rel = image.relative()
        self.methods = {rel[d + off] for d in DESCRIPTORS for off in (24, 32)}
        self.methods.update(OTHER)

    def _real(self, entry, args, real=P.REAL):
        if real != P.REAL:
            return super()._real(entry, args, real)
        return super()._real(entry, args, set(real) | self.methods)


def words(*args):
    return struct.pack("<" + "Q" * len(args), *args)



def dispatch_inner(col, data):
    """Read field triples at helper entry or intercept the inline loop."""
    entry, disc = 0x46F4CC0, 0x648F680
    col._fresh([(P.FIELD, data)])
    col.node(P.V.SCRATCH, 39)
    seen = []
    cpu = col.m
    original_calls = dict(cpu.calls)
    original_slots = dict(cpu.slots)
    rel = cpu.memory.image.relative()

    def handover(m):
        pos = m.regs[X.RSI]
        for i in range(12):
            child, ptr, desc = (m.memory.read(pos + j * 8, 8) for j in range(3))
            seen.append((child, m.memory.read(ptr, 8) if child == 38 else ptr - P.FIELD, desc))
            if child == 38:
                assert desc == disc
                break
            pos += 24
        m.regs[X.RAX] = P.V.OK

    def visit(m):
        ptr = m.regs[X.RDI]
        child = (m.regs[X.RSI] - m.memory.read(P.V.SCRATCH + 8, 8)) // 24
        desc = m.regs[X.RBP]
        seen.append((child, m.memory.read(ptr, 8) if child == 38 else ptr - P.FIELD, desc))
        m.regs[X.RAX] = P.V.OK

    try:
        for helper in P.HELPERS + (0x41AF940,):
            cpu.calls[helper] = handover
        for d in DESCRIPTORS:
            cpu.slots[rel[d + 24]] = visit
        # Mark existing children to isolate the visits in the inline loop.
        base = cpu.memory.read(P.V.SCRATCH + 8, 8)
        for i in range(39):
            cpu.memory.write(base + i * 24, 8, 0)
        result = col._real(entry, {X.RDI: P.FIELD, X.RSI: P.V.SCRATCH}, (entry,))
        assert result == P.V.OK
    finally:
        cpu.calls = original_calls
        cpu.slots = original_slots
    return seen


def sample(raw, flags, place):
    data = bytearray(P.P_SIZE)
    fill = []

    def put(off, *items):
        data[off:off + 8 * len(items)] = words(*items)

    def text(off, enabled):
        if enabled:
            ptr = place + off
            value = bytes([65 + flags % 26, off % 128, 97])
            put(off, len(value), ptr, len(value))
            fill.append((ptr, value))
        else:
            put(off, HIGH, 0, 0)

    put(0, raw)
    if raw in (0, 1, 3):
        put(8, 0x8100000000000000 + flags)
        for j, off in enumerate((16, 32, 48)):
            put(off, 1 if flags & (1 << j) else 0, 0x7512345600000000 + off)
        for j, off in enumerate((64, 184, 208)):
            text(off, flags & (8 << j))
        if flags & 64:
            for off in (88, 112, 136, 160):
                text(off, True)
        else:
            put(88, HIGH)
        put(232, 0xFFFFFFFFFFFF1234)
    elif raw in (2, 6, 7, 8, 11, 12):
        data[8] = flags
    elif raw == 4:
        text(8, flags)
    elif raw == 5:
        put(8, flags & 1, 777)
        text(24, flags & 2)
        text(48, flags & 4)
        put(72, 1000 + flags)
    elif raw == 9:
        text(8, True)
    elif raw == 10:
        text(8, flags & 4)
        put(32, 0x8877887799889988)
        data[40] = flags % 4
        data[48:68] = bytes(range(20))
    elif raw == 16:
        for j, off in enumerate((8, 24, 40, 56)):
            put(off, (flags >> j) & 1, off + 0xFFFF0000)
        for j, off in enumerate((72, 80, 88)):
            put(off, 803 + off if flags & (16 << j) else 0)
    elif raw == 19:
        put(8, 0x900012345678ABCD)
        data[16] = flags
    else:
        assert raw in (13, 14, 15, 17, 18)
        put(8, 0xCBA9234500000000 + flags, 9087 + flags)
    return bytes(data), fill


def run(col, samples):
    results, tree, kept = col.p_values(samples)
    assert results == [P.V.OK] * len(samples) and not col.leaks(kept)
    return tree, R.digest_lines(tree)


def build():
    assert __debug__
    image = X.load_image(ROOT / "artifacts/node/115/hl-node", SHA)
    rel = image.relative()
    col = Collector(image)
    assert rel[0x6493F88 + 24] == 0x46F4CC0 and col.m.memory.read(0x6493F90, 8) == 240
    cases, samples, traces, indices = {}, [], {}, []
    groups = []
    for raw in range(20):
        data, _ = sample(raw, 0, P.STRINGS)
        helper, items = col.dispatch(data)
        assert helper == 0x41AED60 and items[0][:3] == (0x68, 0, 0x6493F88)
        assert items[-1][-1] == 0x4D
        trace = dispatch_inner(col, data)
        tag = 1 if raw < 2 else raw - 2
        assert trace[-1] == (38, tag, 0x648F680)
        for child, off, desc in trace[:-1]:
            assert child < 38 and 0 <= off < P.P_SIZE
            assert desc in DESCRIPTORS and off + col.m.memory.read(desc + 8, 8) <= P.P_SIZE
        traces[str(raw)] = [[c, p, hex(d)] for c, p, d in trace]
        indices.extend(t[0] for t in trace[:-1] if raw not in (1, 3))
        n = {0: 128, 1: 128, 3: 1, 5: 8, 10: 8, 16: 128}.get(raw, 2)
        group = []
        for flags in range(n):
            data, fill = sample(raw, flags, P.STRINGS + len(samples) * 256)
            assert all(ptr + len(buf) <= E.ARENA for ptr, buf in fill)
            tree, digests = run(col, [(data, fill)])
            assert tree[155] == words(0x4D) and tree[104][38] == words(tag)
            cases[str(len(samples))] = digests
            group.append(len(samples))
            samples.append((data, fill))
        groups.append(group)
    assert indices == [*range(1, 10), 0, *range(10, 38)]
    assert traces["0"] == traces["1"] == traces["3"]
    for group in groups:
        if len(group) > 1:
            block = [group[0], group[-1]]
            cases[",".join(map(str, block))] = run(col, [samples[i] for i in block])[1]
    for a in range(0, 20, 4):
        block = [group[-1] for group in groups[a:a + 4]]
        cases[",".join(map(str, block))] = run(col, [samples[i] for i in block])[1]
    hashes = {}
    for address in sorted(col.methods | {P.P_VISIT, P.P_CREATE}):
        if address in col.m.seen:
            a, b = image.exact_fde(address)
            hashes[hex(a)] = [hex(b), hashlib.sha256(col.m.memory.bytes_at(a, b - a)).hexdigest()]
    return dict(sha256=SHA, bodies=hashes, dispatch=traces,
                descriptors={hex(d): [hex(rel[d + off]) for off in (24, 32)] for d in DESCRIPTORS},
                samples=[[data.rstrip(b"\0").hex(), [[at, raw.hex()] for at, raw in fill]]
                         for data, fill in samples], cases=cases)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    doc = build()
    assert (HERE / "oracle.json").read_text(encoding="utf-8") == json.dumps(doc, indent=1, sort_keys=True) + "\n"
    print("SHA-256", SHA)
    print(len(doc["bodies"]), "FDEs,", len(doc["samples"]), "images,",
          len(doc["cases"]), "cases, 20 selectors, 18 alternatives and 38 payload children")
