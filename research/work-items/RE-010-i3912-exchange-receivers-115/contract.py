"""Interpret vote BB(l) from entry through the balance changes. RE-010 #3912."""
import hashlib
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent

MANIFEST_EXTERNAL = frozenset()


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

sys.path.insert(0, str(HERE.parent / 'RE-010-i3912-global-hl-only-perps-115'))
from replay import H, LAYOUTS, OUT, Rig, S, SHA, S_SIZE, VOTE, require, words, x

SETTERS = dict(A=0x2c552f0, B=0x55c8120, C=0x55c86c0)
MAX = (1 << 64) - 1
ZERO = bytes(20)
ADDRESSES = [ZERO, bytes([17])*20, bytes([34])*20, bytes(range(1, 21)),
             bytes(range(1, 20)) + b'\x15', bytes(19) + b'\xff']
# Initial system balance, hold, zero-account balance, initial_usdc_evm_system_balance, address indices.
CASES = [
    (24, 0, 8, 1, '1'), (24, 0, 8, 1, '2'), (24, 0, 8, 1, '3'),
    (24, 0, 8, 25, '0'), (24, 0, 8, 24, '0'), (24, 0, 8, 23, '0'),
    (24, 1, 8, 24, '0'), (24, 1, 8, 23, '0'), (24, 12, 8, 12, '0'),
    (MAX, 1, 8, MAX, '0'), (MAX, 0, 0, MAX, '0'),
    (24, 0, 8, 0, '0'), (24, 0, 8, 0, '1'), (24, 0, 8, 0, '2'),
    (0, 0, 0, 0, '3'), (1, 1, 0, 0, '4'), (24, 5, 8, 0, '5'),
    (24, 0, MAX-24, 0, '3'), (24, 0, MAX-23, 0, '3'), (MAX, 0, 1, 0, '3'),
    (24, 0, 8, 0, '33034'), (24, 0, 8, 0, '340034'),
    (24, 0, 8, 24, '0130'), (24, 6, 8, 18, '031'),
]


class Contract(Rig):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.memory.statics[0x64fd9a8] = 0  # completed lazy empty-row initialization
        require(image.relative()[0x64e4ea8] == 0x4524e40, 'report slot')
        self.slots[0x4524e40] = self.real.hooks[0x4524e40] = self.report

    def report(self, m):
        require(m.regs[x.RDI] == 0, "unexpected report kind")
        self.reports.append({0x6487478: "HoldSub", 0x6487460: "WeiAdd"}[m.regs[x.RSI]])

    def alloc_bytes(self, raw):
        p = self.take(len(raw))
        self.memory.put_bytes(p, raw)
        return p

    def seed(self, label, special, total, held, other, initial):
        self.begin()
        self.reports = []
        self.label = label
        self.system = ADDRESSES[2] if special == 0 else b'\x20' + bytes(19)
        self.initial = S + (0x4dd8 if label == 'C' else 0x4268)
        m = self.memory
        self.tokens = self.alloc_bytes(bytes(2*0x158))
        for i in range(2):
            m.put_bytes(self.tokens + i*0x158 + 0x12c, b'\1' + ADDRESSES[i+1] + b'\x03')
        m.put_bytes(S + 0x80, words(int(special >= 0), max(special, 0)))
        m.put_bytes(S + 0xa8, words(2, self.tokens, 2))
        m.put_bytes(S + 0x610, words(0, 8, 0, 0))
        m.put_bytes(self.initial, words(initial))
        self.slots_at = []
        # The actual #115 address hashes populate the 16-bucket indices, as in
        # RE-004-i3908-spot-transfer-credit-emulation-115. All users exist.
        for balances in [True, False]:
            users = [self.system, ZERO] if balances else [self.system]
            off, stride, fn = ((0x3f0, 0x70, 0x4717440) if balances else
                               (0x14d8 if label == 'C' else 0x968, 0x60, 0x2b6e540))
            table = self.take(16*8 + 32) + 16*8
            rows = self.take(stride*16)
            ctrl = bytearray([255]*16)
            m.put_bytes(S + off, words(16, rows, len(users), table, 15, 14-len(users), len(users), 1, 2))
            for i, key in enumerate(users):
                h = self.run(fn, {x.RDI: 1, x.RSI: 2, x.RDX: self.alloc_bytes(key)})
                j = h % 16
                while ctrl[j] != 255:
                    j = (j + 1) % 16
                ctrl[j] = h >> 57
                m.put_bytes(table - 8*(j+1), words(i))
                row = rows + i*stride
                if balances:
                    val = self.alloc_bytes(words(0, other if i else total, 0 if i else held, 99))
                    self.slots_at.append(val + 8)
                    m.put_bytes(row, words(1, val, 0, 1, 0, 8))
                    m.put_bytes(row + 0x50, words(h) + key)
                else:
                    m.put_bytes(row, words(h))
                    m.put_bytes(row + 0x48, key)
            m.put_bytes(table, bytes(ctrl)*2)

    def vote(self, index):
        self.seen.clear()
        self.reports.clear()
        m = self.memory
        old = m.bytes_at(S, S_SIZE)
        before = m.bytes_at(self.tokens, 2*0x158)
        m.put_bytes(VOTE, words(95, (1 << 63) + 1) + ADDRESSES[index])
        m.put_bytes(OUT, bytes(0x70))
        self.run(LAYOUTS[self.label][0], {x.RDI: OUT, x.RSI: VOTE, x.RDX: S})
        require(SETTERS[self.label] in self.seen, self.label)
        status = m.read(OUT, 2)
        require(status in (0xee, 0x1a2), status)
        detail = '-' if status == 0x1a2 else m.bytes_at(m.read(OUT+8, 8), m.read(OUT+16, 8)).decode()
        new = bytearray(m.bytes_at(S, S_SIZE))
        after = bytearray(m.bytes_at(self.tokens, 2*0x158))
        if status == 0x1a2:
            off = self.initial - S
            new[off:off+8] = old[off:off+8]
            if index:
                new[0x610:0x630] = old[0x610:0x630]
                after[0x12c:0x142] = before[0x12c:0x142]
        require(new == old and after == before, 'unexpected Exchange or metadata change')
        a, b = self.slots_at
        require(m.read(a+16, 8) == m.read(b+16, 8) == 99 and m.read(b+8, 8) == 0, 'balance fields')
        require(m.read(self.tokens + 0x12c, 1) == 1, 'contract presence')
        addr = ADDRESSES.index(m.bytes_at(self.tokens + 0x12d, 20))
        extra = int.from_bytes(m.bytes_at(self.tokens + 0x141, 1), 'little', signed=True)
        count = m.read(S + 0x628, 8)
        holders = set()
        for i in range(count):
            j = (m.read(S + 0x620, 8) + i) % m.read(S + 0x610, 8)
            row = m.read(S + 0x618, 8) + 48*j
            holders.add(m.bytes_at(row, 20))
        require(holders in (set(), {ZERO, self.system}) and len(holders) == count, 'holder keys')
        return [f'{status:x}', detail, m.read(self.initial, 8), m.read(a, 8), m.read(a+8, 8),
                m.read(b, 8), addr, extra, count, ','.join(map(str, self.reports)) or '-']


def main():
    check_manifest()
    image = x.load_image(expected=SHA)
    rig = Contract(image)
    print(SHA)
    rows = ['special\ttotal\thold\tzero\tinitial\tsequence\tstep\tstatus\tdetail\tnew_initial\tsystem\tnew_hold\tnew_zero\tcontract\textra\tholders\treports']
    for special in [-1, 0, 1]:
        for total, hold, other, initial, sequence in CASES:
            seed = (special, total, hold, other, initial)
            answers = []
            for label in LAYOUTS:
                rig.seed(label, *seed)
                answers.append([rig.vote(int(key)) for key in sequence])
            require(answers[0] == answers[1] == answers[2], (seed, sequence, answers))
            for step, answer in enumerate(answers[0]):
                rows.append('\t'.join(map(str, [*seed, sequence, step, *answer])))
    raw = ('\n'.join(rows) + '\n').encode()
    path = HERE / 'contract.tsv'
    if sys.argv[1:] == ['--write']:
        path.write_bytes(raw)
    require(path.read_bytes() == raw, 'vote results changed')
    print(len(rows)-1, 'steps per executor', len(LAYOUTS)*(len(rows)-1), 'votes', hashlib.sha256(raw).hexdigest())
    for site, key, initial in [(0x2c554cd, 3, 1), (0x2c554f4, 3, 0), (0x2c553d7, 0, 24)]:
        branch, = H.jcc_sites(image, site, site + (6 if site == 0x2c553d7 else 2))
        changed = Contract(image, H.flip(image, branch))
        for probe in (rig, changed):
            probe.seed('A', -1, 24, 0, 8, initial)
        require(changed.vote(key) != rig.vote(key), hex(site))
        print(f'{site:#x} changed by branch inversion')


if __name__ == '__main__':
    main()
