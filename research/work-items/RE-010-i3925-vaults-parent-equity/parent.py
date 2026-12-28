"""RE-010 #3925. Join both #115 parent walks to the real amount calculation."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-010-i3925-vaults-position-equity'))
from equity import AMOUNT, SHA, isolated, require, x

EQUITY, FOLLOWER = 0x44aad40, 0x44ab020
OUT = HERE.parents[2] / 'src/hl-node/tests/data/vault_parent_equity_115.tsv'


class World(isolated.markets.World):
    def open(self, *args):
        super().open(*args)
        self.context = self.zero(24)
        self.words(self.context, self.CH, self.S+0x80, self.S+0x670)
        self.parent, self.leaf = self.zero(184), self.zero(0xe8)
        self.keys = [self.who(k) for k in ('a1', 'c1', 'c2')]
        self.memory.put_bytes(self.leaf+8, b''.join(self.keys))
        self.memory.write(self.leaf+0xe6, 2, len(self.keys))
        self.member = self.new(20, self.who('b0'))
        self.miss = self.new(20, self.who('35'))
        self.lookups = None
        self.results = []
        self.traces = 0

    def step(self, row):
        if row.va == AMOUNT and self.lookups is not None:
            require(self.b(self.regs[x.RDI], 24) == self.b(self.context, 24), 'amount context')
            self.lookups.append(self.b(self.regs[x.RSI], 20))
        return super().step(row)

    def probe(self, pc, expected, member=None):
        self.lookups = []
        args = (self.parent, self.context) if member is None else (self.parent, member, self.context)
        value = self.call(pc, args)
        require(self.lookups == expected, f'{pc:#x}: {self.lookups!r} != {expected!r}')
        self.lookups = None
        self.traces += 1
        return (value ^ (1 << 63)) - (1 << 63)

    def apply(self, fields):
        result = super().apply(fields)
        if not self.made:
            self.results.append('-')
            return result
        owner = self.who('v0')
        original = dict(self.vaults())[owner]
        self.memory.copy(self.parent, original, 184)
        self.words(self.parent, 2, self.leaf, 0, len(self.keys))
        keys = [owner, *self.keys]
        gross = self.probe(EQUITY, keys)
        share = self.probe(FOLLOWER, keys, self.member)
        require(self.probe(FOLLOWER, [], self.miss) == 0, 'absent follower')
        self.memory.write(self.parent, 4, 1)
        alone = self.probe(EQUITY, [owner])
        self.probe(FOLLOWER, [owner], self.member)
        require(gross != alone, 'child values did not contribute')
        self.results.append(f'{gross}:{share}')
        return result


def boundaries(image):
    high, low = (1 << 63) - 1, -(1 << 63)
    for cash, expected in [((high-3, 10, -high, 53), 53), ((low+2, -7, high, -22), -23)]:
        w = World(image, None)
        addresses = [w.who(k) for k in ('b0', 'a1', 'c1', 'c2')]
        w.open(dict(zip(addresses, cash)), [], bytes(20), 1.0, 0, 10)
        w.memory.put_bytes(w.parent+0x8c, addresses[0])
        w.words(w.parent, 2, w.leaf, 0, len(w.keys))
        value = w.probe(EQUITY, addresses)
        require(value == expected and len(w.logs) == 1, (value, w.logs))
        print('saturation', *cash, '->', value, 'reports', len(w.logs))


def controls(image):
    case = next(c for c in isolated.scenarios.directed() if c[0] == 'lifecycle')
    for at, old, new, entry in ((0x44aad69, 2, 3, EQUITY), (0x44ab16f, 2, 3, FOLLOWER),
                                (0x44aad57, 0x8c, 0x8d, EQUITY), (0x44ab158, 0x8c, 0x8d, FOLLOWER)):
        require(image.blob[image.offset(at)] == old, 'control moved')
        try:
            isolated.trading.run(image, case, patches={at: new}, World=World)
        except AssertionError as error:
            require(str(error).startswith(f'{entry:#x}:'), error)
            print(f'{at:#x}: {old:#x} -> {new:#x}: rejected at {entry:#x} on account order')
        else:
            raise AssertionError(f'{at:#x}: mutation survived')


def main():
    image = x.load_image(expected=SHA)
    print(SHA)
    for addr in (EQUITY, FOLLOWER, AMOUNT):
        print('FDE', *map(hex, image.exact_fde(addr)))
    rows = []
    for case in isolated.scenarios.directed():
        if case[0] not in ('lifecycle', 'isolated_short', 'three_flag', 'isolated_flag_loss'):
            continue
        world, lines = isolated.trading.run(image, case, World=World)
        require(isolated.VECTORS.read_text().count('\n'.join(lines)+'\n') == 1, 'changed trading state')
        require(len(world.results) == len(case[5]), 'step count')
        rows.append('\t'.join([case[0], *world.results]))
        print(case[0], world.traces, 'walks', flush=True)
    require(len(rows) == 4, 'case count')
    boundaries(image)
    controls(image)
    data = '\n'.join(rows)+'\n'
    if sys.argv[1:] == ['--save']:
        OUT.write_text(data)
    require(OUT.read_text() == data, 'parent or follower value changed')


if __name__ == '__main__':
    main()
