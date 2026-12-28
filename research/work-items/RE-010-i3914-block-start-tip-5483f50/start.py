"""RE-010 #3914. Stop at the first domain call, return, panic or divide fault."""
from collections import Counter
from pathlib import Path
import runpy
import struct


MANIFEST_EXTERNAL = frozenset({'../../../src/l1-shared/tests/block_start_115.rs', '../../../src/l1-shared/src/block_start.rs'})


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
    here = Path(__file__).resolve().parent
    entries = manifest_entries((here / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(here).as_posix() for p in here.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((here / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')

HERE = Path(__file__).resolve().parent
H = runpy.run_path(str(HERE.parent/'RE-010-i3914-agent-tracker-emulation-115/verify.py'))
x, require, date = H['x'], H['require'], H['make_ts']
BEGIN, STEP, TIP = 0x2bdf270, 0x5483850, 0x5483f50
ENTRIES = {BEGIN: (1662, 0x2bdf8f0, (0x2bdf405, 0x2bdf53a)),
           STEP: (1779, 0x54b66b0, (0x54839e1, 0x5483b17)),
           TIP: (1811, 0x54a9c70, (0x54840fd, 0x5484233))}
OUT, HOLDER, TIME, STATE = (x.HEAP_BASE+i for i in (0, 128, 512, 4096))
MAX = 2**64-1
TIMES = [date(-1, 12, 31, 23, 59, 59), date(0, 1, 1, 0, 0, 0),
         date(1969, 12, 31, 23, 59, 59, 999999999), date(1970, 1, 1, 0, 0, 0),
         date(1970, 1, 1, 0, 0, 0, 999999), date(1970, 1, 1, 0, 0, 0, 1000000),
         date(1970, 1, 1, 0, 0, 1), date(1970, 1, 1, 0, 0, 1, 999999),
         date(1970, 1, 1, 0, 0, 1, 1000000), date(2016, 12, 31, 23, 59, 59, 1123456789),
         date(2024, 2, 29, 12, 34, 56, 789123456), date(2100, 3, 1, 0, 0, 0),
         date(2400, 2, 29, 23, 59, 59), date(262142, 12, 31, 23, 59, 59, 999999999)]
RAW = [struct.pack('<III', *ts) for ts in TIMES]


def cases():
    # Incoming clock, stored clock, height, round, configured height, switch
    # byte, chain tag, period, last bucket and closure flag.
    for i in range(len(TIMES)):
        for j in sorted({i, max(i-1, 0), min(i+1, len(TIMES)-1)}):
            for period, last in [(1, 0), (1000, 0), (2**32, 1), (MAX, MAX), (0, 1)]:
                yield i, j, 42, MAX-i, 43, 2, 0, period, last, i % 2
    for height in (0, MAX-1, MAX):
        for switch in (0, 1, 2, 3, 254, 255):
            for chain in (0, 3, 4):
                for period in (0, 10):
                    yield 8, 10, height, 0, min(MAX, height+1), switch, chain, period, 3, 1
    for i in (5, 6, 7, 8, 9, 10):
        for last in (0, 1, 999, 1000, 1001, 1483228800122, 1483228800123, 1709210096788, 1709210096789):
            yield i, 10, 8, 77, 8, 1, 1, 1, last, 0


class Boundary(Exception):
    pass


def prepare(image, entry, poison):
    size, work, _ = ENTRIES[entry]
    require(image.exact_fde(entry) == (entry, entry+size), 'entry')
    m = x.Machine(image)
    m.memory.fresh = (bytes([poison])*x.STACK_SIZE, bytes([poison])*0x6000)
    rel = image.relative()
    for a in (0x64df730, 0x64e4f00):
        m.memory.statics[a] = rel[a]

    def now(cpu):
        require(cpu.regs[x.RDI] == 1, 'clock id')
        cpu.regs[x.RAX] = cpu.regs[x.RDX] = 0
        cpu.keep_rdx = True

    def timed(cpu):
        arg = cpu.regs[x.RDI]
        st, incoming, old, flag = (cpu.memory.read(arg+i, 8) for i in range(0, 32, 8))
        require(st == STATE and incoming == TIME, 'work captures')
        raise Boundary('work', RAW.index(cpu.memory.bytes_at(old, 12)), cpu.memory.read(flag, 1))

    def schedule(cpu):
        require(entry != BEGIN and cpu.regs[x.RSI] == STATE+(0x4c30 if entry == TIP else 0x40c0), 'rows')
        require(cpu.memory.bytes_at(cpu.regs[x.RDX], 12) == cpu.memory.bytes_at(STATE+0x60, 12), 'cutoff')
        raise Boundary('skip')

    def panic(cpu):
        require((cpu.regs[x.RDI], cpu.regs[x.RSI], cpu.regs[x.RDX]) == (0x7db393, 14, 0x6492ef0), 'panic')
        raise Boundary('panic')

    m.calls = {0x5c842e0: now, work: timed}
    m.slots = {rel[0x64df730]: panic, rel[0x64e4f00]: schedule}
    return m


def execute(m, entry, case):
    i, j, height, round_id, stop, switch, chain, period, last, flag = case
    chain_at, a, b, halt, guard = ((0x170a, 0x1978, 0x1a98, 0x4518, 0x4d08) if entry == TIP
                                   else (0xb9a, 0xe08, 0xf28, 0x39a8, 0x4198))
    mem = m.memory
    mem.reset(0x6000)
    m.seen.clear()
    m.steps = 0
    mem.put_bytes(STATE, struct.pack('<QQ', 1, 77))
    mem.put_bytes(STATE+0x60, RAW[j]+RAW[0])
    mem.put_bytes(STATE+0x1310, struct.pack('<Q', 99)+RAW[1])
    mem.put_bytes(TIME, RAW[i])
    mem.write(HOLDER, 8, STATE)
    mem.write(STATE+0x28, 8, height)
    mem.write(STATE+halt, 8, stop)
    mem.write(STATE+halt+8, 1, switch)
    mem.write(STATE+chain_at, 1, chain)
    mem.put_bytes(STATE+guard, struct.pack('<QQ', period, last))
    if entry == BEGIN:
        args = {x.RDI: STATE, x.RSI: TIME, x.RDX: round_id, x.RCX: flag}
    else:
        args = {x.RDI: OUT, x.RSI: HOLDER, x.RDX: TIME, x.RCX: round_id, x.R8: flag}
    try:
        m.run(entry, args)
        require(entry == BEGIN, 'unexpected return')
        result = 'skip'
    except Boundary as exc:
        result = exc.args[0]
        if result == 'work':
            require(exc.args[1:] == (j, flag), 'closure inputs')
    except x.Halt as exc:
        require(str(exc) in [f'division by zero at {pc:#x}' for pc in ENTRIES[entry][2]], str(exc))
        result = 'division'
    read = lambda off: mem.read(STATE+off, 8)
    stamp = lambda off: RAW.index(mem.bytes_at(STATE+off, 12))
    require(read(a) == read(b) == read(0x30) == round_id, 'round copies')
    require((read(0), read(8)) == ((1, 0) if result == 'skip' else (0, 77)), 'phase')
    tip = read(0x1310), stamp(0x1318)
    if entry != TIP:
        require(tip == (99, 1), 'unexpected tip write')
    return (result, read(0x28), stamp(0x60), stamp(0x6c), read(guard+8)), tip


def controls(image):
    sites = {BEGIN: (0x2bdf313, 0x2bdf32b), STEP: (0x548390a, 0x548391d), TIP: (0x548400a, 0x548401d)}
    for entry, (mask, selector) in sites.items():
        for addr, old, new, chain, original, changed in (
                (mask, 1, 2, 0, 'panic', 'work'), (selector, 3, 4, 3, 'work', 'panic')):
            m = prepare(image, entry, 0x5a)
            case = (8, 10, MAX, 0, MAX, 1, chain, 10, 3, 1)
            require(m.read_code(addr, 1)[0] == old, 'control input')
            require(execute(m, entry, case)[0][0] == original, 'control case')
            m.cache.clear()
            m.patches[addr] = new
            require(execute(m, entry, case)[0][0] == changed, 'control escaped')
    print('six mask and selector mutations detected')


def replay():
    image = x.load_image(x.BINARY, H['SHA256'])
    print('node #115', H['SHA256'])
    clocks = ['\t'.join(map(str, ts)) for ts in TIMES]
    rows = ['incoming\tstored\theight\tround\tstop\tswitch\tchain\tperiod\tlast\tflag\tboundary\tnew_height\tcurrent\tprevious\tbucket\ttip_height\ttip_time']
    cases_all = list(cases())
    common, tips = [], []
    for entry in ENTRIES:
        for poison in (0xa5, 0x5a):
            m = prepare(image, entry, poison)
            visits, counts = set(), Counter()
            for index, case in enumerate(cases_all):
                state, tip = execute(m, entry, case)
                if index == len(common):
                    common.append(state)
                require(common[index] == state, 'layout/fill disagreement')
                if entry == TIP:
                    if index == len(tips):
                        tips.append(tip)
                    require(tips[index] == tip, 'tip fill dependence')
                visits.update(m.seen)
                counts[state[0]] += 1
            require(set(ENTRIES[entry][2]) <= visits and len(counts) == 4, 'division and exits')
            print(hex(entry), hex(poison), len(visits), 'instructions', dict(sorted(counts.items())))
    controls(image)
    for case, result, tip in zip(cases_all, common, tips, strict=True):
        rows.append('\t'.join(map(str, case+result+tip)))
    return {'clocks.tsv': '\n'.join(clocks)+'\n', 'starts.tsv': '\n'.join(rows)+'\n'}


if __name__ == '__main__':
    check_manifest()
    for name, data in replay().items():
        require((HERE/name).read_text() == data, name)
