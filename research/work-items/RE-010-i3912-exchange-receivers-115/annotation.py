"""Trace selector 15 from three HIP-3 dispatchers to the PerpDexs writer field."""
import hashlib
import struct
from contract import Rig, S, S_SIZE, OUT, H, x, SHA, require, words

LAYOUTS = [
    # Entry, selector table, layout shift, PerpDexs access call.
    (0x2c47660, 0x60a7a8, 0, 0x2c4b6e6),
    (0x55aca20, 0x926c08, 0xb70, 0x55b0a83),
    (0x55b2720, 0x92729c, 0, 0x55b6783),
]
TIME = struct.pack('<III', 16580646, 60, 500)
MARKETS = (b'abc:B', b'abc:A', b'abc:C')


class Annotate(Rig):
    def step(self, ins):
        if ins.va == 0x446aef0:
            self.registry.append(self.regs[x.RSI])
        if ins.va == 0x42017d0:
            self.access.append((self.regs[x.RDI], self.regs[x.RSI]))
        return super().step(ins)

    def check(self, layout, coin, redirect=False):
        start, table, shift, site = layout
        self.begin()
        self.seen.clear()
        self.registry, self.access = [], []
        m = self.memory
        m.put_bytes(S, bytes(S_SIZE))
        m.put_bytes(OUT, bytes(0x70))

        def put(raw):
            p = self.take(len(raw))
            m.put_bytes(p, raw)
            return p

        def string(raw):
            return words(len(raw), put(raw), len(raw))

        action = put(words(15, 1 << 63, 0, 0) + string(coin) + string(b'one') +
                     string(b'two') + words(0, 8, 0) + bytes(256))
        caller = put(bytes([1])*20)
        houses = put(bytes(2*0x510))
        m.put_bytes(S + 0x60, TIME)
        m.put_bytes(S + 0x7c0 + shift, words(2, houses, 2))
        empty = bytes(0x3e0) + words(0, 8, 0, 0)
        dexes = {k: put(empty) for k in (0, 0xb70)}
        for k, dex in dexes.items():
            m.put_bytes(S + 0x3ac0 + k, words(2, dex, 2))
        schema = put(bytes(256))
        m.put_bytes(schema, string(b'abc'))
        m.put_bytes(schema + 0x70, bytes([1])*20)
        m.put_bytes(houses + 0x378, words(1 << 63))
        m.put_bytes(houses + 0x510 + 0x4a0, words(schema))
        for i, names in enumerate([(b'BTC',), MARKETS]):
            array = put(b''.join(string(v) + words(0) for v in names))
            m.put_bytes(houses + i*0x510, words(len(names), array, len(names)))
            m.put_bytes(houses + i*0x510 + 0x50, words(i))
        state = m.bytes_at(S, S_SIZE)
        self.run(start, {x.RDI: OUT, x.RSI: S, x.RDX: caller, x.RCX: action})
        require(H.table_target(self.image, table, 15) in self.seen, 'selector')
        require(m.bytes_at(S, S_SIZE) == state, 'state header changed')
        selected = shift ^ (0xb70 if redirect else 0)
        dex = dexes[selected]
        require(m.bytes_at(dexes[selected ^ 0xb70], len(empty)) == empty, 'other layout')
        tag = m.read(OUT, 1)
        if coin in MARKETS:
            require(tag == 14 and site in self.seen, 'success')
            require(self.registry == [S + 0x7c0 + shift], self.registry)
            require(self.access == [(S + 0x3ac0 + selected, 1)], self.access)
            require(m.bytes_at(dex, 0x3e0) == bytes(0x3e0), 'outside ring')
            cap, buf, head, count = (m.read(dex + 0x3e0 + 8*i, 8) for i in range(4))
            require((cap, head, count) == (4, 3, 1), 'ring')
            entry = buf + head*120
            key = m.read(entry, 8)
            require(key == 10000 + MARKETS.index(coin), 'global key')
            for off, text in [(16, b'one'), (40, b'two')]:
                require(m.bytes_at(m.read(entry + off, 8), m.read(entry + off + 8, 8)) == text, text)
            require(m.bytes_at(entry + 104, 12) == TIME, 'timestamp')
        else:
            require(tag == 15 and not self.access and site not in self.seen, 'refusal')
            require(m.bytes_at(dex, len(empty)) == empty, 'refusal write')
            key = '-'
        print(hex(start), 'redirect' if redirect else 'original', coin.decode(), 'tag', tag,
              'PerpDexs', [hex(p - S) for p, _ in self.access], 'key', key)


def main():
    image = x.load_image(expected=SHA)
    print('node #115', SHA)

    def raw(va, length):
        off = image.offset(va)
        return image.blob[off:off + length]

    def u32(n):
        return struct.pack('<I', n)

    require(raw(0x459810, 8) == b'PerpDexs', 'field name')
    for va, field in [(0x5480d89, 0x3ac0), (0x5481d39, 0x4630)]:
        require(raw(va, 30) == b'\x4d\x8d\x87' + u32(field) + b'\x48\x8d\x15' +
                struct.pack('<i', 0x459810 - (va + 14)) + bytes.fromhex('4889e7 b908000000 4c89f6 e8') +
                u32(0x52fa060 - (va + 30) & 0xffffffff), 'writer')
        print('writer', hex(va), 'PerpDexs', hex(field))
    require(image.relative()[0x64e6b10] == 0x42017d0, 'mutable accessor')
    rig = Annotate(image)
    for layout in LAYOUTS:
        start, table, shift, site = layout
        _, end = image.exact_fde(start)
        require(start < site - 30 < site + 6 <= end, 'call outside FDE')
        print(hex(start), hex(end), end - start, hashlib.sha256(raw(start, end-start)).hexdigest())
        require(raw(site, 6) == b'\xff\x15' + u32(0x64e6b10 - (site + 6)), 'call')
        require(raw(site - 30, 7) == b'\x48\x81\xc7' + u32(0x3ac0 + shift), 'add rdi')
        for coin in MARKETS + (b'BTC', b'abc:D'):
            rig.check(layout, coin)
        patches = dict(enumerate(u32(0x3ac0 + (shift ^ 0xb70)), site - 27))
        Annotate(image, patches).check(layout, b'abc:A', redirect=True)


if __name__ == '__main__':
    main()
