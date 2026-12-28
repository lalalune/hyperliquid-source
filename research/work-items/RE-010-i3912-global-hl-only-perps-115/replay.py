"""RE-010 #3912. Interpret global vote n on synthetic main-DEX markets. No native execution."""
import hashlib
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent

MANIFEST_EXTERNAL = frozenset({'../../../src/exchange/tests/global_hl_only_perps_115.rs'})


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

sys.path.insert(0, str(HERE.parent / 'RE-010-i3919-cap-markets-vote'))
import verify as cap
from verify import H, LAYOUTS, OUT, S, S_SIZE, VOTE, words, x

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
ARMS = {'A': 0x28ced2e, 'B': 0x538e2cb, 'C': 0x53990eb}
LIMIT = 'π' * 50
NAMES = list('ABCDEFGHIJKLMNOP') + [LIMIT]
CASES = [
    ('1', '-'), ('-', '+A'), ('1', '+A'), ('1', '-B'), ('1', '+B'), ('1', '-A'),
    ('1', '-B,+C'), ('1', '+A,-A'), ('1', '-A,+A'), ('1', '+A,-A,+A'),
    ('1', '+a'), ('1', '+AB'), ('1', '+Z,+A'), ('1', '+A,+Z'),
    ('1', '+A,+0'), ('1', '+A,+Z,+0'), ('1', '+Z,-B,+A'),
    ('1', '+A,+AZ,-B'), ('1', '+A,+Z,+AA,-B'), ('0,1', '-A,-B,+AA'),
    ('1', '+100b'), ('1', '+A,+101b'), ('1', '+Z,+101b'), ('1', '+101b,-B'),
    ('-', ','.join('+' + c for c in reversed(NAMES[:16]))),
    ('-', '+Z,' + ','.join('+' + c for c in reversed(NAMES[:16]))),
    ('0,1,2,3,4,5,6,7,8,9,10', '+L,-F,-K,+P,+A'),
    ('1', '+A*10000'), ('1', '+A*10001'),
]


def require(ok, why):
    if not ok:
        raise ValueError(why)


def changes(text):
    if text == '-':
        return []
    result = []
    for row in text.split(','):
        name, _, count = row[1:].partition('*')
        key = {'100b': LIMIT, '101b': LIMIT + 'a'}.get(name, name)
        result.extend([(key, row[0] == '+')] * int(count or '1'))
    return result


class Rig(cap.Rig):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        require(image.relative()[0x64df588] == 0x635a7a0, 'realloc')
        self.slots[0x635a7a0] = self.resize
        self.real.hooks[0x635a7a0] = self.resize
        for slot, fun, marker in [(0x64df9f8, 'bcmp', 0x800), (0x64dfb50, 'memcmp', 0x810)]:
            require(H.T.upsert.import_name(image, slot) == fun, fun)
            self.memory.statics[slot] = x.MARK_BASE + marker
            self.slots[x.MARK_BASE + marker] = self.compare

    def compare(self, m):
        length = m.regs[x.RDX]
        a, b = (m.memory.bytes_at(m.regs[r], length) for r in (x.RDI, x.RSI))
        m.regs[x.RAX] = ((a > b) - (a < b)) & 0xffffffff

    def resize(self, m):
        old, size = m.regs[x.RDI], m.regs[x.RSI]
        ptr = self.take(size)
        m.memory.copy(ptr, old, min(size, self.live.pop(old)))
        m.regs[x.RAX] = ptr

    def vote(self, label, case):
        handler, _, _, registry = LAYOUTS[label]
        self.begin()
        self.seen.clear()
        mem = self.memory
        before, rows = case
        initial = [] if before == '-' else list(map(int, before.split(',')))

        def put(buf):
            addr = self.take(len(buf))
            mem.put_bytes(addr, buf)
            return addr

        def string(text):
            raw = text.encode()
            return words(len(raw), put(raw), len(raw))

        names = b''.join(string(t) + words(0) for t in NAMES)
        universe = put(names)
        house = words(len(NAMES), universe, len(NAMES)) + bytes(0x510 - 24)
        house_at = put(house)
        dex = put(bytes(0x200))
        at = dex + 0x168
        fixed = set(self.live)
        mem.put_bytes(at, self.btree(initial, 8))
        state = bytearray(S_SIZE)
        state[registry:registry+24] = words(1, house_at, 1)
        offset = 0x4630 if label == 'C' else 0x3ac0
        state[offset:offset+24] = words(1, dex, 1)
        mem.put_bytes(S, bytes(state))
        values = changes(rows)
        count = len(values)
        data = b''.join(string(t) + words(flag) for t, flag in values)
        mem.put_bytes(VOTE, words(32, count, put(data) if count else 8, 0, count))
        mem.put_bytes(OUT, bytes(0x70))
        self.run(handler, {x.RDI: OUT, x.RSI: VOTE, x.RDX: S})
        require(ARMS[label] in self.seen, 'vote n')
        status, detail = mem.read(OUT, 2), '-'
        if status == 0x68:
            p, length = mem.read(OUT + 16, 8), mem.read(OUT + 24, 8)
            detail = mem.bytes_at(p, length).decode()
            fixed.add(p)
        require(mem.bytes_at(S, S_SIZE) == state and mem.bytes_at(house_at, 0x510) == house
                and mem.bytes_at(universe, len(names)) == names, 'unexpected state write')
        require(mem.bytes_at(dex, 0x168) == bytes(0x168) and mem.bytes_at(at + 24, 128) == bytes(128),
                'outside the set')
        require(set(self.live) == fixed | self.nodes(at), 'allocation balance')
        return f'{status:x}', detail, ','.join(map(str, self.members(at))) or '-'


def main():
    image = x.load_image(expected=SHA)
    cap.USED = x.HEAP_SIZE  # Include the 10,001-key map in the synthetic arena.
    rig = Rig(image)
    print(SHA)
    rows = ['before\tchanges\tstatus\tunknown\tafter']
    for case in CASES:
        answers = [rig.vote(label, case) for label in LAYOUTS]
        require(len(set(answers)) == 1, (case, answers))
        rows.append('\t'.join((*case, *answers[0])))
    for label, (entry, table, _, _) in LAYOUTS.items():
        require(H.table_target(image, table, 12) == ARMS[label], 'selector')
        print(f'{entry:#x} word 32 -> {ARMS[label]:#x}: {len(CASES)} votes')
    raw = ('\n'.join(rows) + '\n').encode()
    print('oracle.tsv', hashlib.sha256(raw).hexdigest())
    path = HERE / 'oracle.tsv'
    if sys.argv[1:] == ['--write']:
        path.write_bytes(raw)
    require(path.read_bytes() == raw, 'different vote results')
    for site, case in [(0x44d8ba8, ('1', '+A')), (0x24a4a5c, ('1', '+A')), (0x44d8ba8, ('1', '-B'))]:
        branch, = H.jcc_sites(image, site, site + 2)
        changed = Rig(image, H.flip(image, branch))
        require(changed.vote('A', case) != rig.vote('A', case), 'unchanged mutation')
        print(f'{site:#x} inverted branch changed {case}')


if __name__ == '__main__':
    check_manifest()
    main()
