#!/usr/bin/env python3
"""RE-015 node #115: emulated vectors for the two `enum Chain` decoders behind Locus `chn`.

Runs the pinned machine code in the shared offline interpreter tools/x86_115.py (the binary is never
executed; its bytes are read as data after the SHA-256 check in x86_115.load_image):

  A. 0x467f840, the element-5 decoder of the byte-payload Locus visitor 0x2fc21d0, for every byte
     value 0..255. Its callee 0x3046740 runs for real.
  B. 0x2f35c20, the live MessagePack `chn` decoder called from 0x332c430 at 0x332d195 and 0x332f373,
     over a corpus of MessagePack inputs: every variant name in every string width, every index in
     every unsigned width, one-entry maps, and invalid names, indices, types, lengths and truncations.
     0x2f35c20, 0x3183e50, 0x4680060, 0x4682470, 0x4682610, 0x16815e0 (slot 0x64dfca8), 0x14ba160
     (slot 0x64dff98) and the error builders 0x2f7fef0, 0x14a9620 and 0x3046740 run for real.

Only these library slots are stubbed: the formatter 0x64df6e8 (records the template address and the
first argument, returns an empty String), allocation 0x64df480/0x64df490, copy 0x64df508 and release
0x64df4a0. Any other call stops the run.

    python3 research/work-items/RE-015-node115-chain-decode-emulation/emulate.py          # check
    python3 research/work-items/RE-015-node115-chain-decode-emulation/emulate.py --write  # regenerate
"""
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import x86_115 as X  # noqa: E402

OUT = HERE / 'vectors.tsv'
SHARED_DECODE = X.decode


def decode_local(read, va):
    """The shared decoder lacks register-form `cvtss2sd` (F3 0F 5A /r, used by 0x14bc500 to widen the
    float32 for Unexpected::Float); decode it here instead of editing tools/x86_115.py."""
    raw = read(va, 4)
    if raw[:3] == b'\xf3\x0f\x5a' and raw[3] >> 6 == 3:
        return X.Insn(va, 4, 'cvtss2sd.local', ('x', raw[3] >> 3 & 7), ('x', raw[3] & 7))
    return SHARED_DECODE(read, va)


X.decode = decode_local


class Machine(X.Machine):
    def step(self, row):
        if row.op != 'cvtss2sd.local':
            return super().step(row)
        single = struct.unpack('<f', (self.xmm[row.b[1]] & 0xFFFFFFFF).to_bytes(4, 'little'))[0]
        widened = int.from_bytes(struct.pack('<d', single), 'little')
        self.xmm[row.a[1]] = self.xmm[row.a[1]] & ~0xFFFFFFFFFFFFFFFF | widened
        return row.next

NAMES = ['Local', 'Sandbox', 'Testnet', 'Mainnet']
REAL_B = {0x2f35c20, 0x3183e50, 0x4680060, 0x4682470, 0x4682610, 0x16815e0, 0x14ba160, 0x14bc150, 0x14bc1c0,
          0x14bc400, 0x14bc500, 0x14bc5f0, 0x45e1df0, 0x3025e80, 0x2f7fef0, 0x14a9620, 0x3046740,
          0x141c980, 0x141e0e0, 0x30273d0, 0x14bc860, 0x45e00a0, 0x45b83d0,
          0x14bc6e0, 0x14bc760}
# library slots that run for real: RELATIVE slot -> target (checked against .rela.dyn)
SLOTS = {0x64dfca8: 0x16815e0, 0x64dff98: 0x14ba160, 0x64df640: 0x141ca00, 0x64df648: 0x1687c30}
FIX_RANGES = (0x00, 0x80, 0x90, 0xa0, 0xe0)
UNEXPECTED = {0: 'bool', 1: 'unsigned', 2: 'signed', 3: 'float', 7: 'unit', 9: 'newtype_struct', 10: 'seq', 11: 'map'}
DE, INP, RES = X.HEAP_BASE + 0x100, X.HEAP_BASE + 0x1000, X.HEAP_BASE + 0x200


def template_text(img, va):
    raw = img.blob[img.offset(va):img.offset(va) + 96]
    out, i = [], 0
    while i < len(raw) and raw[i]:
        n = raw[i]
        if n == 0xc0:            # argument placeholder with default formatting (one byte)
            out.append('{}')
            i += 1
            continue
        if n >= 0x80:
            raise ValueError(f'template piece {n:#x} at {va + i:#x} is not modelled')
        out.append(raw[i + 1:i + 1 + n].decode('latin-1'))
        i += 1 + n
    return ''.join(out)


class Run:
    def __init__(self, img, real):
        self.img = img
        self.m = Machine(img)
        self.m.real = frozenset(real)
        self.fmt = []
        self.heap = X.HEAP_BASE + 0x10000
        relative = img.relative()
        for slot, target in SLOTS.items():          # library slots that run for real
            assert relative[slot] == target
            self.m.memory.statics[slot] = target
        self.sizes = {}
        # stubbed slots: RELATIVE targets 0x141e3a0 (formatter), 0x6355830 (allocation), 0x635a7a0
        # (reallocation), 0x635de30 (release); GLOB_DAT `memcpy` has no addend, so its own slot
        # address keys the stub
        for slot, hook in ((0x64df6e8, self.format_inner), (0x64df480, self.alloc), (0x64df588, self.realloc),
                           (0x64df4a0, None), (0x64df508, self.memcpy)):
            target = relative.get(slot, slot)
            self.m.memory.statics[slot] = target
            self.m.slots[target] = hook or (lambda mm: None)

    def format_inner(self, m):
        args = m.regs[X.RDX]
        first = m.memory.read(args, 8)
        self.fmt.append((m.regs[X.RSI], first))
        for k, v in ((0, 0), (8, 1), (16, 0)):
            m.memory.write(m.regs[X.RDI] + k, 8, v)

    def fresh(self, size):
        at = self.heap
        self.heap += (size + 15) & ~15
        self.sizes[at] = size
        return at

    def alloc(self, m):
        m.regs[X.RAX] = self.fresh(m.regs[X.RDI])

    def realloc(self, m):
        old, size = m.regs[X.RDI], m.regs[X.RSI]
        new = self.fresh(size)
        m.memory.copy(new, old, min(self.sizes[old], size))
        m.regs[X.RAX] = new

    def memcpy(self, m):
        m.memory.copy(m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX])
        m.regs[X.RAX] = m.regs[X.RDI]


def unexpected_text(m, at):
    """serde::de::Unexpected: tag byte, then the payload of the payload-carrying variants."""
    tag = m.memory.read(at, 1)
    kind = UNEXPECTED.get(tag, f'tag{tag}')
    if tag == 0:
        return f'{kind} {m.memory.read(at + 1, 1)}'
    if tag in (1, 2, 3):
        word = m.memory.read(at + 8, 8)
        if tag == 2:
            word -= (word >> 63) << 64
        if tag == 3:
            word = repr(struct.unpack('<d', word.to_bytes(8, 'little'))[0])
        return f'{kind} {word}'
    return kind


def io_text(img, word):
    """io::Error bit-packed repr: tag 0 = &'static SimpleMessage {message, kind}, tag 3 = Simple(kind)."""
    if word & 3 == 3:
        return f'io kind {word >> 32}'
    if word & 3 == 0:
        p = img.relative()[word]
        n = int.from_bytes(img.blob[img.offset(word + 8):img.offset(word + 8) + 8], 'little')
        kind = img.blob[img.offset(word + 16)]
        return f'io kind {kind} "{img.blob[img.offset(p):img.offset(p) + n].decode()}"'
    return f'io word {word:#x}'


def run_byte(img, b):
    r = Run(img, {0x467f840, 0x3046740})
    r.m.memory.reset()
    r.m.run(0x467f840, {X.RDI: RES, X.RSI: b})
    tag = r.m.memory.read(RES, 1)
    (tmpl, unexp), = r.fmt
    assert r.m.seen >= {0x30467bd}
    return dict(tag=tag, template=template_text(img, tmpl), unexpected=unexpected_text(r.m, unexp))


def run_msgpack(img, data):
    r = Run(img, REAL_B)
    m = r.m
    m.memory.reset()                             # stack and heap hold the 0xa5 fill mark
    m.memory.put_bytes(INP, data)
    m.memory.write(DE + 0x10, 8, INP)
    m.memory.write(DE + 0x18, 8, len(data))
    m.memory.write(DE + 0x20, 1, 1)          # no peeked marker
    m.memory.write(DE + 0x22, 2, 0x400)      # depth budget
    m.run(0x2f35c20, {X.RDI: RES, X.RSI: DE})
    consumed = len(data) - m.memory.read(DE + 0x18, 8)
    tag, val = m.memory.read(RES, 1), m.memory.read(RES + 1, 1)
    note = '-'
    if tag == 7:                                 # Utf8Error: the visit_bytes error (if any) was dropped
        some, length = m.memory.read(RES + 16, 1), m.memory.read(RES + 17, 1)
        assert some in (0, 1)
        note = f'utf8 valid_up_to {m.memory.read(RES + 8, 8)} error_len {length if some else "-"}'
    elif r.fmt:
        assert len(r.fmt) == 1 and tag == 6, (r.fmt, tag)
        tmpl, first = r.fmt[0]
        note = template_text(img, tmpl)
        if note.startswith('unknown variant'):   # first argument: the &str variant name
            p, n = m.memory.read(first, 8), m.memory.read(first + 8, 8)
            note += ' | name ' + (m.memory.bytes_at(p, n).hex() or '-')
        else:                                    # first argument: serde Unexpected
            note += ' | ' + unexpected_text(m, first)
    elif tag in (0, 1):                          # InvalidMarkerRead / InvalidDataRead(io::Error)
        note = io_text(img, m.memory.read(RES + 8, 8))
    elif tag == 2:                               # TypeMismatch(Marker)
        disc = m.memory.read(RES + 1, 1)
        note = f'marker {disc:#04x}'
        if disc in FIX_RANGES:                   # FixPos, FixMap, FixArray, FixStr, FixNeg carry a payload byte;
            note += f' payload {m.memory.read(RES + 2, 1)}'  # for the others that byte is not written
    elif tag == 4:                               # LengthMismatch(u32)
        note = f'length {m.memory.read(RES + 4, 4)}'
    elif tag != 9:
        note = 'raw ' + m.memory.bytes_at(RES, 16).hex()
    return dict(tag=tag, value=val if tag == 9 else None, consumed=consumed, note=note)


def corpus():
    rows = []
    for i, n in enumerate(NAMES):
        b = n.encode()
        rows += [(f'fixstr {n}', bytes([0xa0 | len(b)]) + b), (f'str8 {n}', b'\xd9' + bytes([len(b)]) + b),
                 (f'str16 {n}', b'\xda\x00' + bytes([len(b)]) + b), (f'str32 {n}', b'\xdb\x00\x00\x00' + bytes([len(b)]) + b),
                 (f'bin8 {n}', b'\xc4' + bytes([len(b)]) + b),
                 (f'fixmap1 {n}:nil', b'\x81' + bytes([0xa0 | len(b)]) + b + b'\xc0'),
                 (f'map16 {n}:nil', b'\xde\x00\x01' + bytes([0xa0 | len(b)]) + b + b'\xc0'),
                 (f'fixmap1 {n}:0', b'\x81' + bytes([0xa0 | len(b)]) + b + b'\x00'),
                 (f'fixmap1 {n}:true', b'\x81' + bytes([0xa0 | len(b)]) + b + b'\xc3'),
                 (f'fixint {i}', bytes([i])), (f'uint8 {i}', bytes([0xcc, i])), (f'uint16 {i}', bytes([0xcd, 0, i])),
                 (f'uint32 {i}', b'\xce\x00\x00\x00' + bytes([i])), (f'uint64 {i}', b'\xcf' + bytes(7) + bytes([i])),
                 (f'fixmap1 {i}:nil', b'\x81' + bytes([i]) + b'\xc0')]
    for t in (b'Main', b'mainnet', b'MAINNET', b'Mainnet ', b'Localx', b'Loca', b'', b'Testnex', b'Sandbo\x00'):
        rows.append((f'fixstr {t!r}', bytes([0xa0 | len(t)]) + t))
    rows += [('fixstr invalid-utf8', b'\xa2\xff\xfe'), ('fixstr Local+invalid', b'\xa6Local\xff'),
             ('bin8 invalid-utf8', b'\xc4\x02\xff\xfe'), ('bin8 Mainnet-1', b'\xc4\x06Mainne'),
             ('bin16 Mainnet', b'\xc5\x00\x07Mainnet'), ('bin32 Local', b'\xc6\x00\x00\x00\x05Local')]
    for i in (4, 5, 127):
        rows.append((f'fixint {i}', bytes([i])))
    rows += [('uint8 4', b'\xcc\x04'), ('uint8 255', b'\xcc\xff'), ('uint16 256', b'\xcd\x01\x00'),
             ('uint64 max', b'\xcf' + b'\xff' * 8), ('fixmap1 4:nil', b'\x81\x04\xc0'), ('fixmap1 7:7', b'\x81\x07\x07'), ('negfixint -1', b'\xff'), ('int8 0', b'\xd0\x00'),
             ('nil', b'\xc0'), ('true', b'\xc3'), ('float32 0', b'\xca' + bytes(4)), ('float64 0', b'\xcb' + bytes(8)), ('fixarray1 [Mainnet]', b'\x91\xa7Mainnet'),
             ('fixmap0', b'\x80'), ('fixmap2', b'\x82\xa5Local\xc0\xa7Mainnet\xc0'), ('map16 len2', b'\xde\x00\x02'),
             ('map32 len1 Testnet:nil', b'\xdf\x00\x00\x00\x01\xa7Testnet\xc0'), ('map16 truncated', b'\xde\x00'),
             ('empty', b''), ('fixstr truncated', b'\xa7Main'), ('str8 no length', b'\xd9'),
             ('fixstr Mainnet + trailing', b'\xa7Mainnet\xc0'), ('str8 truncated body', b'\xd9\x07Ma'),
             ('int64 3', b'\xd3' + bytes(7) + b'\x03'), ('fixmap1 {}:nil', b'\x81\x80\xc0'),
             ('fixmap1 Mainnet:false', b'\x81\xa7Mainnet\xc2'), ('fixmap1 Mainnet:fixstr0', b'\x81\xa7Mainnet\xa0'),
             ('fixmap1 Mainnet:-1', b'\x81\xa7Mainnet\xff'), ('fixmap1 Mainnet:fixmap1', b'\x81\xa7Mainnet\x81'),
             ('fixmap1 Mainnet:uint8', b'\x81\xa7Mainnet\xcc\x00'), ('fixmap1 Mainnet:<end>', b'\x81\xa7Mainnet'),
             ('fixext1', b'\xd4\x01\x00'), ('fixext4', b'\xd6\x01' + bytes(4)), ('fixext16', b'\xd8\x01' + bytes(16)),
             ('ext8', b'\xc7\x01\x05\x00'), ('ext16', b'\xc8\x00\x01\x05\x00'), ('ext32', b'\xc9\x00\x00\x00\x01\x05\x00'),
             ('reserved', b'\xc1'), ('false', b'\xc2'), ('array16 len0', b'\xdc\x00\x00'),
             ('array32 len1', b'\xdd\x00\x00\x00\x01\xa7Mainnet'), ('fixmap1 map16:nil', b'\x81\xde\x00\x00\xc0'),
             ('int16 -2', b'\xd1\xff\xfe'), ('int32 0', b'\xd2' + bytes(4)), ('uint32 4', b'\xce\x00\x00\x00\x04'),
             ('float32 1.5', b'\xca\x3f\xc0\x00\x00'), ('bin16 truncated length', b'\xc5\x00'),
             ('fixmap1 reserved:nil', b'\x81\xc1\xc0'), ('fixmap1 Mainnet:fixarray2', b'\x81\xa7Mainnet\x92'), ('fixmap1 Mainnet:reserved', b'\x81\xa7Mainnet\xc1')]
    return rows


def generate():
    img = X.load_image()
    for slot, target in SLOTS.items():
        assert img.relative()[slot] == target, hex(slot)
    REAL_B.update(SLOTS.values())
    lines = ['# decoder\tcase\tinput_hex\ttag\tvalue\tconsumed\tnote']
    for b in range(256):
        r = run_byte(img, b)
        lines.append(f'0x467f840\tbyte {b}\t{b:02x}\t{r["tag"]}\t-\t-\t{r["template"]} | {r["unexpected"]}')
    for name, data in corpus():
        try:
            r = run_msgpack(img, data)
            val = '-' if r['value'] is None else str(r['value'])
            lines.append(f'0x2f35c20\t{name}\t{data.hex() or "-"}\t{r["tag"]}\t{val}\t{r["consumed"]}\t{r["note"]}')
        except X.Halt as exc:
            lines.append(f'0x2f35c20\t{name}\t{data.hex() or "-"}\thalt\t-\t-\t{exc}')
    return '\n'.join(lines) + '\n'


def main():
    text = generate()
    if sys.argv[1:] == ['--write']:
        OUT.write_text(text)
        print(f'wrote {OUT.name}: {text.count(chr(10)) - 1} vectors')
        return
    ok = OUT.exists() and OUT.read_text() == text
    print(f'{"PASS" if ok else "FAIL"}  vectors.tsv matches the emulated #115 bytes ({text.count(chr(10)) - 1} vectors)')
    sys.exit(0 if ok else 1)


if __name__ == '__main__':
    main()
