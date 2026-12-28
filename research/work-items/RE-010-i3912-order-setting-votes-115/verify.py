"""RE-010 #3912. Interpret #115 vote bytes through the three settings dispatchers."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent

MANIFEST_EXTERNAL = frozenset({'../../../src/exchange/tests/global_order_settings_115.rs'})


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith('#'):
            continue
        digest, sep, name = line.partition('  ')
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f'malformed MANIFEST line: {line!r}')
        if (name.startswith('/') or '..' in name.split('/')) and name not in external:
            raise ValueError(f'MANIFEST name escapes the packet: {name!r}')
        if name in entries:
            raise ValueError(f'duplicate MANIFEST entry: {name!r}')
        entries[name] = digest
    return entries


def check_manifest():
    from hashlib import sha256
    entries = manifest_entries((HERE / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(HERE).as_posix() for p in HERE.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((HERE / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')
sys.path.insert(0, str(HERE.parent / 'RE-010-i3912-exchange-receivers-115'))
from bole import W, decode
sys.modules.pop("verify", None)  # replay imports its own cap-market verifier
from contract import H, LAYOUTS, MAX, OUT, Rig, S, SHA, S_SIZE, VOTE, require, words, x

LIMIT = MAX // 20
# flag, word and sweep targets for the three executors
ARMS = {
    124: (b'kkk', 0x39fd, 0x39d0, (0x2bf8ae0, 0x54db480, 0x54db710)),
    126: (b'mmm', 0xa71, 0xa60, (0x2bf9660, 0x54dcd30, 0x54dca80)),
}


class Orders(Rig):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        for _, _, _, sites in ARMS.values():
            for target in sites:
                def visit(m, addr=target):
                    require(m.regs[x.RDI] == S, 'sweep receiver')
                    self.called.append((addr, m.memory.bytes_at(S, S_SIZE)))
                self.real.hooks[target] = self.calls[target] = visit

    def apply(self, label, data, tag, selector, amount, flags):
        self.begin()
        self.seen.clear()
        self.called = []
        m = self.memory
        delta = 0xb70 if label == 'C' else 0
        state = bytearray(S_SIZE)
        for i, (_, flag, word, _) in enumerate(ARMS.values()):
            state[flag+delta] = (flags >> i) & 1
            state[word+delta:word+delta+8] = words(11 + i*11)
        m.put_bytes(S, bytes(state))
        m.put_bytes(VOTE, data)
        m.put_bytes(OUT, bytes(112))
        self.run(LAYOUTS[label][0], {x.RDI: OUT, x.RSI: VOTE, x.RDX: S})
        status = m.read(OUT, 2)
        _, flag, word, sites = ARMS[tag]
        if selector < 3:
            state[flag+delta] = int(selector == 0)
        elif amount < LIMIT:
            state[word+delta:word+delta+8] = words(amount)
        rejected = selector == 3 and amount >= LIMIT
        require(status == (0x154 if rejected else 0x1a2), 'return status')
        require(not rejected or m.read(OUT+8, 8) == amount, 'error detail')
        expected = [(sites['ABC'.index(label)], bytes(state))] if selector == 2 else []
        require(self.called == expected, 'sweep target or order')
        require(m.bytes_at(S, S_SIZE) == state, 'state')
        return [hex(status), m.read(OUT+8, 8) if rejected else '-', len(self.called),
                *[m.read(S+offset+delta, width) for _, f, w, _ in ARMS.values()
                  for offset, width in [(f, 1), (w, 8)]]]


def main():
    check_manifest()
    img = x.load_image(expected=SHA)
    print('node #115', SHA)
    rig = Orders(img)
    controls = {}
    rows = ['tag mode word flags status detail calls pool_flag pool_word items_flag items_word raw']
    for tag, (name, flag, word, sites) in ARMS.items():
        for mode, key in enumerate(b'entm'):
            for value in ([0, 1, LIMIT-1, LIMIT, LIMIT+1, MAX] if mode == 3 else [0]):
                variant = b'\xa1' + bytes([key])
                if mode == 3:
                    number = bytes([value]) if value < 128 else b'\xcf' + value.to_bytes(8, 'big')
                    variant = b'\x81' + variant + number
                raw = b'\x82\xa4type\xb0VoteGlobalAction\xa3' + name + variant
                mem = decode(img, raw)
                data = mem.bytes_at(W.V.OUT, 24)
                require(data[:16] == words(tag, mode), 'tag or mode')
                require(mode != 3 or data[16:] == words(value), 'value')
                if value == LIMIT:
                    controls[tag] = data
                for flags in range(4):
                    values = [rig.apply(label, data, tag, mode, value, flags) for label in 'ABC']
                    require(values[0] == values[1] == values[2], 'executor outputs')
                    rows.append(' '.join(map(str, [tag, chr(key), value, flags, *values[0], raw.hex()])))
        print(tag, name.decode(), 'calls', *map(hex, sites))
    text = '\n'.join(rows) + '\n'
    fixture = HERE / 'settings.txt'
    if sys.argv[1:] == ['--write']:
        fixture.write_text(text)
    require(fixture.read_text() == text and len(rows) == 73, 'saved results')
    print('18 MessagePack reads, 72 settings, 216 executor returns')
    for tag, arms in [(124, (0x28d339d, 0x5392468, 0x539d288)),
                      (126, (0x28d239f, 0x539180c, 0x539c62c))]:
        for label, arm in zip('ABC', arms, strict=True):
            branch, = H.jcc_sites(img, arm, arm + 23)
            changed = Orders(img, H.flip(img, branch))
            try:
                changed.apply(label, controls[tag], tag, 3, LIMIT, 3)
            except ValueError as e:
                require(str(e) == 'return status', 'unexpected control failure')
                print(f'{label} {tag} inverted guard in {arm:#x} changes status at limit')
            else:
                raise ValueError('inverted guard went undetected')


if __name__ == '__main__':
    main()
