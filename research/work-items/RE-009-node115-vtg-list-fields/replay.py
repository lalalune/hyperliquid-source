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

# child, descriptor, width, (byte offset, descriptor) list in runner order
GROUPS = {
    0x20: (0x24, 0x6493DD0, 104, [
        (80, 0x64883E0), (32, 0x64885E8), (56, 0x648DAB0), (0, 0x64880E8),
        (16, 0x64880E8), (101, 0x648DAD8), (102, 0x648DAD8), (100, 0x64884F8),
        (103, 0x648DB00),
    ]),
    0x22: (0x27, 0x6493DF8, 56, [
        (0, 0x648F658), (53, 0x6493F38), (24, 0x648F6A8),
        (48, 0x6494298), (52, 0x6494320),
    ]),
    0x57: (0x74, 0x6494028, 168, [
        (16, 0x648F7C0), (40, 0x648F7C0), (64, 0x648F7E8), (88, 0x648F7C0),
        (160, 0x648F630), (112, 0x648F7C0), (0, 0x648F810),
        (161, 0x648F630), (136, 0x648F7C0),
    ]),
}
RUNNERS = {9: 0x41AD3C0, 5: 0x41AD070}


class Collector(P.PCollector):
    def __init__(self, image):
        super().__init__(image)
        rel = image.relative()
        ids = {d for _, d, _, _ in GROUPS.values()}
        ids.update(d for _, _, _, fields in GROUPS.values() for _, d in fields)
        ids.update([0x648E648, 0x648E918])
        self.descriptors = {hex(d): [hex(rel[d + off]) for off in (24, 32)] for d in sorted(ids)}
        self.methods = {rel[d + off] for d in ids for off in (24, 32)} | set(RUNNERS.values())

    def _real(self, entry, args, real=P.REAL):
        return super()._real(entry, args, set(real) | self.methods)

    def inspect_lists(self, entry, data, fields):
        """Stop at the list runner, before it dereferences the string buffers."""
        self._fresh([(P.FIELD, data[8:])])
        seen = []

        def handover(cpu):
            for i in range(len(fields)):
                arg = cpu.regs[X.RSI] + i * 16
                ptr = cpu.memory.read(arg, 8)
                assert cpu.memory.read(arg + 8, 8) == 1
                seen.append((cpu.memory.read(ptr, 8) - P.FIELD, cpu.memory.read(ptr + 8, 8)))
            cpu.regs[X.RAX] = 0x5A

        runner = RUNNERS[len(fields)]
        saved = dict(self.m.calls)
        try:
            self.m.calls[runner] = handover
            result = super()._real(entry, {X.RDI: P.FIELD, X.RSI: P.NODE}, real=(entry,))
        finally:
            self.m.calls = saved
        assert result == 0x5A and seen == fields


def sample(tag, n, base):
    b = bytearray(P.P_SIZE)
    fill = []
    struct.pack_into("<Q", b, 0, P.TAG_BASE + tag)

    def text(pos, active):
        value = bytes([pos, n, 0x65, 0x62]) if n != 1 else b""
        if active:
            struct.pack_into("<QQQ", b, 8 + pos, len(value), base + pos, len(value))
            fill.append((base + pos, value))
        else:
            struct.pack_into("<QQQ", b, 8 + pos, 1 << 63, 0, 0)

    def optional(pos, bit):
        struct.pack_into("<QQ", b, 8 + pos, 0xAA1100FF00000000 | bit,
                         0x8100882233445566 + pos + n)

    if tag == 0x20:
        optional(0, n & 1)
        optional(16, n >> 1 & 1)
        text(32, n & 4)
        text(56, n & 8)
        b[88:108] = bytes(range(n, n + 20))
        b[108:112] = bytes([n % 2, n % 3, (n + 1) % 3, (n + 2) % 3])
    if tag == 0x22:
        text(0, True)
        text(24, True)
        struct.pack_into("<IBB", b, 56, 0xDEADBEEF - n, n % 3, n % 2)
    if tag == 0x57:
        optional(0, n & 1)
        for i, pos in enumerate([16, 40, 64, 88, 112, 136]):
            text(pos, n >> i & 1)
        b[168:170] = bytes([n % 3, (n + 2) % 3])
    return bytes(b), fill


def run(col, samples):
    results, tree, kept = col.p_values(samples)
    assert results == [P.V.OK] * len(samples) and not col.leaks(kept)
    return R.digest_lines(tree)


def build():
    assert __debug__
    image = X.load_image(ROOT / "artifacts/node/115/hl-node", SHA)
    rel = image.relative()
    col = Collector(image)
    rows = (PREV / "arms.tsv").read_text(encoding="utf-8").splitlines()
    samples, cases = [], {}
    for tag, (idx, desc, width, fields) in GROUPS.items():
        row = rows[tag + 1].split("\t")
        start = len(samples)
        for n in range({0x20: 16, 0x22: 6, 0x57: 64}[tag]):
            data, fill = sample(tag, n, P.STRINGS + 256 * len(samples))
            helper, items = col.dispatch(data)
            assert helper == int(row[3], 16) and (idx, 8, desc) == items[0][:3]
            assert f"{idx:#04x}@+0x8:{desc:#x}:unmapped:{width:#x}" == row[5]
            assert col.m.memory.read(desc + 8, 8) == width
            if n == 0:
                col.inspect_lists(rel[desc + 24], data, fields)
            value = run(col, [(data, fill)])
            changed = bytearray(data)
            changed[8 + width] ^= 0xA5
            assert run(col, [(changed, fill)]) == value
            cases[str(len(samples))] = value
            samples.append((data, fill))
        block = list(range(start, len(samples)))
        assert len({cases[str(k)][1] for k in block}) == len(block)
        cases[",".join(map(str, block))] = run(col, [samples[i] for i in block])
    hashes = {}
    for address in sorted(col.methods | {P.P_VISIT, P.P_CREATE, P.LIST_RUNNER}):
        assert address in col.m.seen, hex(address)
        a, b = image.exact_fde(address)
        hashes[hex(a)] = [hex(b), hashlib.sha256(col.m.memory.bytes_at(a, b - a)).hexdigest()]
    return dict(sha256=SHA, bodies=hashes, descriptors=col.descriptors,
                samples=[[data.rstrip(b"\0").hex(), [[at, raw.hex()] for at, raw in fill]]
                         for data, fill in samples], cases=cases)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    doc = build()
    assert (HERE / "oracle.json").read_text(encoding="utf-8") == json.dumps(doc, indent=1, sort_keys=True) + "\n"
    print("SHA-256", SHA)
    print(len(GROUPS), "arms,", len(doc["bodies"]), "FDEs,", len(doc["samples"]),
          "single images,", len(doc["cases"]), "cases, 23 list bindings and 86 padding controls")
