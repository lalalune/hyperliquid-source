"""#3912. Check SpotDeployAction and CValidatorAction::changeProfile identifiers on #115."""
import csv
from hashlib import sha256
from pathlib import Path
import sys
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

PACKETS = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(PACKETS.parents[1] / 'tools'), str(PACKETS / 'RE-010-i3912-action-wire-closing-table')]
import x86_115 as x
import close

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PROFILE = 'CValidatorAction::changeProfile'
SPOT = 'SpotDeployAction'
NAMES = {
    PROFILE: (b'node_ip', b'name', b'description', b'unjailed', b'disable_delegations', b'commission_bps',
              b'signer'),
    SPOT: (b'registerToken', b'registerToken2', b'userGenesis', b'genesis', b'registerSpot',
           b'registerHyperliquidity', b'requestEvmContract', b'setFullName', b'setTokenAnnotation',
           b'setDeployerTradingFeeShare', b'setDeployerLabel', b'enableFreezePrivilege', b'freezeUser',
           b'revokeFreezePrivilege', b'enableQuoteToken', b'disableQuoteToken'),
}
RMP = (0x17fbba0, 0x47d2d80, 0x17fbab0, 0x2f7fe00, 0x47d2c90)
JSON = (0x2cf1360, 0x2cf1270, 0x45a8ef0)
SRC, OUT = x.HEAP_BASE+64, x.HEAP_BASE+256


def require(ok, why):
    if not ok:
        raise ValueError(why)


def scope():
    rows = {}
    with (PACKETS / 'RE-001-node115-ownership-rules/effects.tsv').open() as f:
        for r in csv.DictReader(f, delimiter='\t'):
            for name, desc in [(PROFILE, 'field reader of the changeProfile variant'),
                               (SPOT, 'visitor of the sixteen variants of SpotDeployAction')]:
                if r['evidence'].startswith(desc) and r['change'] == 'move':
                    require(r['owner_under_rules'] == 'action-wire' and r['rule'] == 'R1'
                            and r['strength'] == 'probable', 'owner proposal')
                    rows[int(r['address'], 16)] = dict(r, type=name)
    require(len(rows) == 11, 'scope')
    return rows


def reader(image, address, table, error, is_bytes, names):
    machine = x.Machine(image)
    mem = machine.memory
    rmp = error in RMP
    require(rmp or error in JSON, 'error helper')
    seen = []

    def borrow(m):
        ptr, n = m.regs[x.RSI], m.regs[x.RDX]
        mem.bytes_at(ptr, n).decode('ascii')
        for i, value in enumerate((1 << 63, ptr, n)):
            mem.write(m.regs[x.RDI]+8*i, 8, value)
        seen.append('borrow')

    def unknown(m):
        p, n, t, count = (m.regs[i] for i in ((x.RSI, x.RDX, x.RCX, x.R8) if rmp else
                                                (x.RDI, x.RSI, x.RDX, x.RCX)))
        require((t, count) == (table, len(names)), 'diagnostic variants')
        seen.append(mem.bytes_at(p, n))
        if rmp:
            mem.put_bytes(m.regs[x.RDI], bytes(32))
        else:
            m.regs[x.RAX] = 0x100

    mem.statics[0x64df640] = 0x141ca00
    machine.slots[0x141ca00] = borrow
    machine.calls[error] = unknown
    cases = {b'', *NAMES[PROFILE], *NAMES[SPOT]}
    for name in names:
        cases.add(name + b'\0')
        for i in range(len(name)):
            cases.add(name[:i])
            cases.add(name[:i]+bytes([name[i]^1])+name[i+1:])
    for data in sorted(cases):
        seen.clear()
        mem.reset(512)
        mem.put_bytes(SRC, data)
        require(machine.run(address, {x.RDI: OUT, x.RSI: SRC, x.RDX: len(data)}) == OUT, 'output')
        if data in names:
            require(not seen and mem.read(OUT, 2) == names.index(data)*256 + (9 if rmp else 0), 'index')
        else:
            require(seen == (['borrow', data] if is_bytes else [data]), 'error input')
            require(mem.read(OUT, 1) == (0 if rmp else 1), 'error tag')
    return len(cases)


def compare(node, w, expected):
    a, end = w['start'], w['end']
    require(node.ends[a] == end and w['target'] == 'node115', 'extent')
    native = node.body(a, end)
    require(sha256(native).hexdigest()[:12] == expected['body'], 'review digest')
    unlinked = w['prior_candidate']
    while 'prior_candidate' in unlinked:
        unlinked = unlinked['prior_candidate']
    source = bytearray(close.source(unlinked))
    require(sha256(source).hexdigest() == unlinked['source']['body_sha256'], 'unlinked')
    ops = node.operands(a, end)
    fields = close.records(unlinked)
    require(len(fields) == len(ops) and {r['offset'] for r in fields} == set(ops), 'operand coverage')
    for r in fields:
        off = r['offset']
        kind, dst = ops[off]
        require((r['kind'], r['width'], r['addend']) == ({'lea': 2, 'read': 2, 'call': 4, 'indirect': 9}[kind], 4, -4),
                'relocation')
        source[off:off+4] = (dst - a - off + r['addend']).to_bytes(4, 'little', signed=True)
    require(source == close.source(w) == native, 'placed')
    for off in ops:
        source[off] ^= 1
        require(source != native, 'corrupt field')
        source[off] ^= 1
    return ops


def main():
    check_manifest()
    image = x.load_image(expected=SHA)
    print(SHA)
    node, registry = close.Node(), close.registry()
    rows = scope()
    size = fields = trials = 0
    for a, r in rows.items():
        w = registry[a]
        names = NAMES[r['type']]
        ops = compare(node, w, r)
        jump, table = [dst for kind, dst in ops.values() if kind == 'lea']
        count = max(map(len, names))-min(map(len, names))+1
        entries = struct.unpack(f'<{count}i', node.body(jump, jump+4*count))
        starts = {ins.address for ins in node.md.disasm(node.body(a, w['end']), a)}
        require(all(jump+offset in starts for offset in entries), 'jump target')
        for i, name in enumerate(names):
            pos = table + 16*i
            ptr = node.dynamic[pos][1]
            require(node.body(pos+8, pos+16) == len(name).to_bytes(8, 'little')
                    and node.body(ptr, ptr+len(name)) == name, 'name')
        error, = [dst for kind, dst in ops.values() if kind == 'call' and dst != 0x63f0a50]
        slots = [node.dynamic[t][1] for k, t in ops.values() if k == 'indirect']
        raw = bool(slots)
        if raw:
            require(slots == [0x141ca00, 0x635de30, 0x635de30], 'runtime calls')
        n = reader(image, a, table, error, raw, names)
        print(hex(a), r['type'], 'bytes' if raw else 'str', hex(table), hex(error),
              w['end']-a, len(ops), count, 'slots', n, 'trials', flush=True)
        size += w['end']-a
        fields += len(ops)
        trials += n
    states = close.unwind_states(node)
    require(all(states[a] == 'equal' for a in rows), 'unwind')
    print(len(rows), 'equal frames', size, 'bytes', fields, 'fields', trials, 'trials')


if __name__ == '__main__':
    main()
