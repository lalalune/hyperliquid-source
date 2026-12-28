"""RE-010 #3912. Trace the wei, toggleSpotDusting and validator E payload visitors."""
from pathlib import Path
import csv
import runpy
import struct


MANIFEST_EXTERNAL = frozenset(set())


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
prior = runpy.run_path(str(HERE.parent / 'RE-010-i3912-spot-profile-keys-115/verify.py'))
close, x, require, SHA, SRC, OUT = (prior[k] for k in ('close', 'x', 'require', 'SHA', 'SRC', 'OUT'))
DEPOSIT = 'CDepositAction2'
DUST = 'SpotUserAction'
VOTE = 'ValidatorL1VoteAction::E'
KEYS = {
    DEPOSIT: (b'wei',),
    DUST: (b'toggleSpotDusting',),
    VOTE: (b'token', b'technicalStaker', b'treasuryStaker', b'treasuryEvmAddress', b'evmRebalanceContract'),
}
# One incoming path per selector ending at a reader of the same name table.
PATHS = {
    0x299d750: (0x20fead0,), 0x299d7f0: (0x20d1090,),
    0x468bc30: (0x3a011d0,), 0x468bce0: (0x3a0ca70,), 0x468bdb0: (0x3a011d0,),
    0x53541d0: (0x5729ad0,), 0x5354280: (0x5729ad0,),
    0x2ba6750: (0x1fa02f0, 0x1ffc310, 0x2b84370),
    0x2ba6860: (0x1faa250, 0x1ff0c50, 0x2b817d0),
    0x4453740: (0x3950010, 0x397a5a0, 0x36b6980),
    0x4453850: (0x39471c0, 0x3984620, 0x36b8c90),
    0x58d7ec0: (0x5685b60, 0x56a0f30, 0x4d3f940),
    0x28916b0: (0x2159540, 0x28890e0), 0x28917d0: (0x214fe50, 0x2888e30),
    0x4699fc0: (0x3ad4580, 0x4693ce0), 0x4699e80: (0x3b0fdf0, 0x46943a0),
    0x50ba750: (0x57978c0, 0x50b9210),
}


def scope():
    rows = {}
    with (HERE.parent / 'RE-001-node115-ownership-rules/effects.tsv').open() as f:
        for r in csv.DictReader(f, delimiter='\t'):
            a = int(r['address'], 16)
            if a in PATHS:
                require(r['owner_under_rules'] == 'action-wire' and r['rule'] == 'R1'
                        and r['change'] == 'move', 'ownership ruling')
                rows[a] = dict(r, type={1: DEPOSIT, 2: VOTE, 3: DUST}[len(PATHS[a])])
    require(rows.keys() == PATHS.keys(), 'missing ruling')
    return rows


def check_parents(node, a, table):
    for p in PATHS[a]:
        ops = node.operands(p, node.ends[p]).values()
        require(('call', a) in ops, 'call edge')
        a = p
    require(('lea', table) in ops, 'table in parent')
    if table in (0x6443950, 0x6491e38, 0x64a6cb8):
        # The formatter in the visitor vtable identifies the otherwise
        # ambiguous one-field payload.
        slot = {0x6443950: 0x64287c0, 0x6491e38: 0x6470670, 0x64a6cb8: 0x64ad0c8}[table]
        require(('lea', slot-24) in ops, 'deposit visitor')
        formatter = node.dynamic[slot][1]
        require(('lea', 0x7da093) in node.operands(formatter, node.ends[formatter]).values(), 'formatter')
        require(node.body(0x7da093, 0x7da093+22) == b'struct CDepositAction2', 'deposit')


def single(image, address, table, error, raw, name):
    # For a one-field JSON visitor the result is a nullable pointer.
    json = error in prior['JSON'] + (0x45a8fe0,)
    require(json or error in prior['RMP'] + (0x2f7fef0,), 'helper')
    m = x.Machine(image)
    mem, seen = m.memory, []

    def borrow(cpu):
        ptr, n = cpu.regs[x.RSI], cpu.regs[x.RDX]
        mem.bytes_at(ptr, n).decode('ascii')
        for i, v in enumerate((1 << 63, ptr, n)):
            mem.write(cpu.regs[x.RDI]+8*i, 8, v)
        seen.append('borrow')

    def refuse(cpu):
        args = (x.RDI, x.RSI, x.RDX, x.RCX) if json else (x.RSI, x.RDX, x.RCX, x.R8)
        p, n, t, count = (cpu.regs[i] for i in args)
        require((t, count) == (table, 1), 'expected keys')
        seen.append(mem.bytes_at(p, n))
        if json:
            cpu.regs[x.RAX] = 0x100
        else:
            mem.put_bytes(cpu.regs[x.RDI], bytes(32))

    mem.statics[0x64df640] = 0x141ca00
    m.slots[0x141ca00] = borrow
    m.calls[error] = refuse
    cases = {name, name + b'\0', *KEYS[DEPOSIT], *KEYS[DUST], *KEYS[VOTE]}
    for i in range(len(name)):
        cases.add(name[:i])
        cases.add(name[:i]+bytes([name[i]^1])+name[i+1:])
    for data in sorted(cases):
        seen.clear()
        mem.reset(512)
        mem.put_bytes(SRC, data)
        args = {x.RDI: SRC, x.RSI: len(data)} if json else {x.RDI: OUT, x.RSI: SRC, x.RDX: len(data)}
        result = m.run(address, args)
        ok = data == name
        if json:
            require(result == (0 if ok else 0x100), 'JSON pointer')
        else:
            require(result == OUT and mem.read(OUT, 1) == (9 if ok else 0), 'RMP result')
        require(seen == ([] if ok else ['borrow', data] if raw else [data]), 'error arguments')
    return len(cases)


def main():
    check_manifest()
    image = x.load_image(expected=SHA)
    print(SHA)
    node, registry = close.Node(), close.registry()
    size = fields = trials = 0
    for a, row in scope().items():
        w = registry[a]
        keys = KEYS[row['type']]
        ops = prior['compare'](node, w, row)
        tables = [dst for kind, dst in ops.values() if kind == 'lea']
        table = tables.pop()
        for i, name in enumerate(keys):
            at = table + 16*i
            ptr = node.dynamic[at][1]
            require(node.body(at+8, at+16) == len(name).to_bytes(8, 'little')
                    and node.body(ptr, ptr+len(name)) == name, 'field')
        check_parents(node, a, table)
        err, = [t for k, t in ops.values() if k == 'call' and t != 0x63f0a50]
        slots = [node.dynamic[t][1] for k, t in ops.values() if k == 'indirect']
        require(not slots or slots == [0x141ca00, 0x635de30, 0x635de30], 'runtime calls')
        if len(keys) == 1:
            require(not tables, 'one field')
            count = single(image, a, table, err, bool(slots), keys[0])
        else:
            jump, = tables
            starts = {ins.address for ins in node.md.disasm(node.body(a, w['end']), a)}
            require(not slots and all(jump+i in starts for i in struct.unpack('<16i', node.body(jump, jump+64))),
                    'length switch')
            count = prior['reader'](image, a, table, err, False, keys)
        size += w['end']-a
        fields += len(ops)
        trials += count
        print(hex(a), row['type'], 'bytes' if slots else 'str', hex(table), hex(err),
              len(ops), count, 'via', *map(hex, PATHS[a]), flush=True)
    states = close.unwind_states(node)
    require(all(states[a] == 'equal' for a in PATHS), 'unwind')
    print(len(PATHS), 'equal frames', size, 'bytes', fields, 'fields', trials, 'trials')


if __name__ == '__main__':
    main()
