"""RE-012. Trace both sides of the #115 admission diagnostic call graph."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
PRIOR = HERE.parent / 'RE-012-node115-ip-admission'
sys.path.insert(0, str(PRIOR))
from replay import (Object, SHA256, binding, callers, compare, controls, displacement,
                    load_image, pools, read, require, select, sha, sites, stable, summarize)

WORKER = b'unexpected rayon thread index'
LABELS = [
    (0x4774d28, 0x4774d3f, 0x7e15c1, WORKER),
    (0x476a592, 0x476a5a9, 0x7e13ec, b'lock ordering violations'),
    (0x476a79d, 0x476a7b4, 0x7e1404, b'recursive lock'),
    (0x478806a, 0x478807b, 0x7e1ca1, b'bad lock_id'),
]
# Bind each format argument at its actual caller. Four debug adapters have
# indistinguishable normalized instruction bodies.
LEAS = {
    0x47711a0: 0x43be6f, 0x4771264: 0x6496560,
    0x4774c9b: 0x64965f8, 0x4774cd4: 0x64965f8, 0x4774db0: 0x432670,
    0x4774d5f: 0x4769f70, 0x4774d75: 0x476a0f0, 0x4774d8b: 0x476a170,
    0x476a53f: 0x444a53, 0x476a5c7: 0x4769f70, 0x476a5dd: 0x4769ff0,
    0x476a74a: 0x444a53, 0x476a7da: 0x4769f70, 0x476a7f3: 0x476a0f0,
    0x476a80c: 0x476a170, 0x476a831: 0x432670,
    0x4788027: 0x444a53, 0x4788098: 0x4769f70, 0x47880b4: 0x476a0f0, 0x47880d0: 0x476a070,
    0x5bbc070: 0x940502, 0x5bbc077: 0x64bdbd8, 0x5bbe03e: 0x94057b, 0x5bbe045: 0x64bdc38,
}
CALLS = {
    0x476a390: [0x4774caf], 0x476a290: [0x4774ce1], 0x477d230: [0x476a4e9],
    0x154b3b0: [0x477d2a5, 0x477d34d],
    0x5c842e0: [0x4774d03, 0x476a56a, 0x476a775, 0x4788049],
    0x1563d10: [0x4774d13, 0x476a57a, 0x476a785, 0x4788056],
    0x5c9b900: [0x4774dbc, 0x476a60e, 0x476a83d, 0x4788105],
    0x4787f20: [0x4774e1b, 0x4774e98, 0x476a92e], 0x5bbdf60: [0x5bbc05c],
}
SITES = {
    0x4770f9b: '488d4608', 0x4770fc0: '4889442428',
    0x4774ddc: '498b16498b4e08488d7270', 0x4774e22: '498b16498b4e08488d7270',
    0x477150a: '41c6861803000001', 0x47849d1: '44894c2414', 0x47849dc: '4889b42488000000',
    0x4784c18: '807c241400741c488b84248800000080b8a002000001750bbf32000000',
    0x4770fe5: '31c9', 0x4774c6c: '807e20000f84ac010000',
    0x4774cb9: '4084ed0f851a01000048c7c078fbffff64488338000f8408010000',
    0x5bbbf6c: '48c7c078fbffff64488338000f85f200000064488918',
    0x5bbdf6c: '48c7c078fbffff644839380f85c10000006448c70000000000',
    0x4774fa4: '48c7c380eeffff', 0x4787f3d: '49c7c680eeffff',
    0x476a666: '496bcd38', 0x476a694: '4c896d18',
    0x4774e00: '4989e041b901000000', 0x4774e46: '4989e041b901000000',
    0x476a55a: 'c78424200100005f000000', 0x476a765: 'c78424d80000006d000000',
    0x478803c: 'c744243867000000',
}


def native(im):
    rel = im.relative()
    edges, labels, locations = [], [], []
    for pc, pattern in SITES.items():
        require(read(im, pc, len(pattern)//2).hex() == pattern, f'site {pc:#x}')
    for pc, dest in list(LEAS.items()) + [(a, c) for a, _, c, _ in LABELS]:
        b = read(im, pc, 7)
        require(b[:2] == b'\x48\x8d' and b[2] & 0xc7 == 5 and
                displacement(pc, b, 3) == dest, f'lea {pc:#x}')
        edges.append(dict(pc=pc, insn=b.hex(), operand=dest))
    for dest, sources in CALLS.items():
        for pc in sources:
            b = read(im, pc, 6)
            if b[0] == 0xe8:
                b = b[:5]
                operand = displacement(pc, b, 1)
            else:
                require(b[:2] == b'\xff\x15', 'indirect call')
                operand = displacement(pc, b, 2)
            require(rel.get(operand, operand) == dest, f'call {pc:#x}')
            edges.append(dict(pc=pc, insn=b.hex(), operand=operand, callee=im.exact_fde(dest)))
    for pc, imm, dest, expected in LABELS:
        tag, = struct.unpack('<I', read(im, imm, 4))
        require(tag & 1 and read(im, dest, tag >> 1) == expected, 'format argument')
        labels.append(dict(pc=pc, address=dest, tag_address=imm, tag=tag, text=expected.decode()))
    require(rel[0x64965f8] == 0x4774fa0, 'held stack key')
    for addr, literal in [(0x940502, b'assertion failed: t.get().is_null()'),
                          (0x94057b, b'assertion failed: t.get().eq(&(self as *const _))'),
                          (0x444a53, b'base/src/lock_id.rs'), (0x43be6f, b'\xc0\r_ip_semaphore\0')]:
        require(read(im, addr, len(literal)) == literal, f'literal {addr:#x}')
    for addr, expected in [(0x64bdbd8, 704), (0x64bdc38, 685)]:
        path, line, column = im.location(addr, rel)
        require(path.endswith('/rayon-core/src/registry.rs') and (line, column) == (expected, 13),
                'worker TLS location')
        locations.append(dict(address=addr, path='/'.join(path.split('/')[-3:]), line=line, column=column))
    context = []
    for start in (0x5bbbf40, 0x5bbdf60, 0x4774fa0, 0x476a290):
        _, end = im.exact_fde(start)
        context.append(dict(start=start, end=end, target=read(im, start, end-start).hex()))
    return dict(edges=edges, labels=labels, worker_sites=locations, sites=SITES, context=context)


class Units:
    """Resolve references by full object symbol before removing disambiguators."""

    def __init__(self, directory):
        deps = directory / 'release/deps'
        root, = (p.name for p in deps.glob('ip_admission-????????????????')
                 if p.samefile(deps.parent/'ip-admission'))
        self.definitions = {}
        self.local = []
        self.edges = []
        for prefix in ['ip_admission.', 'node115_base-', 'core-', 'rand-']:
            for path in sorted(deps.glob(root + '.' + prefix + '*.o')):
                obj = Object(path)
                if prefix == 'ip_admission.':
                    self.local.append(obj)
                for sym in obj.symbols:
                    if sym[1] and sym[4] in (1, 2):
                        self.definitions.setdefault(sym[0], []).append((obj, sym))

    def root(self, fragment):
        obj, name, _, _ = select(self.local, fragment, 0)
        return obj, name

    def referent(self, fn, offset):
        obj, name = fn
        _, s, _, _, _ = self.symbol(fn)
        (_, k, a, sym), = (r for r in obj.rela(s) if r[0] == offset)
        require(a == -4 and k in (2, 4, 9), 'edge relocation')
        n = sym[0].removeprefix('.text.')
        self.edges.append(dict(parent=stable(name), offset=offset, kind=k, child=stable(n)))
        if sym[1] and not sym[1].startswith('.text.'):
            return obj, sym
        (child,) = self.definitions[n]
        return child

    def symbol(self, fn):
        obj, name = fn
        (sym,) = (s for j, s in self.definitions[name] if j is obj)
        _, section, value, size, kind = sym
        require(kind == 2 and value == 0 and len(obj.data[section]) == size, 'complete STT_FUNC')
        return sym

    def follow(self, fn, offset, fragment):
        obj, sym = self.referent(fn, offset)
        require(fragment in sym[0] and sym[4] == 2, 'unexpected callee ' + sym[0])
        return obj, sym[0]

    def literal(self, fn, offset, expected):
        obj, (_, s, v, _, _) = self.referent(fn, offset)
        require(obj.data[s][v:v+len(expected)] == expected, 'object data')

    def table(self, im, fn, offset, address):
        obj, (_, sec, v, _, _) = self.referent(fn, offset)
        size, methods = TABLES[address]
        head = struct.pack('<QQQ', 0, size, 8)
        require(obj.data[sec][v:v+24] == read(im, address, 24) == head, 'vtable header')
        entries = list(obj.rela(sec))
        require(len(entries) == len(methods), 'vtable extent')
        slots = []
        for i, (at, kind, delta, (n, *_)) in enumerate(entries):
            dest, fragment = methods[i]
            require(at == v + 24 + 8*i and kind == 1 and delta == 0 and fragment in n
                    and im.relative()[address+24+8*i] == dest, 'vtable method')
            slots.append(dict(offset=24+8*i, target=dest, symbol=stable(n)))
        return slots


DEBUG = 'Debug$GT$3fmt'
TABLES = {
    0x6496410: (16, [(0x14cd3b0, '9write_str'), (0x4767320, '10write_char'), (0x4767420, '9write_fmt')]),
    0x6496638: (8, [(0x47733b0, DEBUG)]),
    0x6496dd0: (8, [(0x4773140, DEBUG)]),
    0x6496df0: (8, [(0x4773220, DEBUG)]),
    0x64078f8: (24, [(0x1686bd0, '9write_str'), (0x1686b70, '10write_char'), (0x168aa10, '9write_fmt')]),
}
DATA = {
    0x43b857: b'\xc0\0', 0x7e13e7: b'[...]', 0x459fd8: b'true', 0x479247: b'false',
    0x46eadc: b'[', 0x46e84e: b']', 0x459fb0: b'Some', 0x45a0c0: b'None',
    0x46e7c4: b'(', 0x46e7c5: b'(\n', 0x46e7c2: b',\n', 0x46e84d: b')',
}
SLOTS = {
    0x64e0120: (0x1688720, '9Arguments'), 0x64df6f0: (0x1680500, '3fmt5write'),
    0x64df720: (0x167fa70, '9Formatter3pad'), 0x64dfa40: (0x167e150, '9DebugList5entry'),
    0x64e0f20: (0x154b3b0, 'lock_id7observe'), 0x64df480: (0x6355830, '_rjem_malloc'),
    0x64df508: ('memcpy', 'memcpy'), 0x64df498: (0x141e264, '12handle_error'),
    0x64df4a0: (0x635de30, '_rjem_sdallocx'),
}
DIRECT = {0x4772eb0: DEBUG, 0x477c270: DEBUG, 0x477c340: DEBUG, 0x477dd40: DEBUG,
          0x4773140: DEBUG, 0x4787e90: 'do_reserve_and_handle', 0x63f0a50: '_Unwind_Resume'}
OPERANDS = {
    0x5bb99c0: [0x64df4a0], 0x4767320: [], 0x4767420: [0x6496410, 0x64df6f0],
    0x477d230: [0x64e0f20, 0x64df480, 0x64df508, 0x64e0f20, 0x4787e90, 0x64df508,
                0x64df498, 0x64df4a0, 0x63f0a50],
    0x47733b0: [0x459fd8, 0x64df720, 0x479247, 0x64df720],
    0x477c270: [0x46eadc, 0x6496dd0, 0x64dfa40, 0x46e84e],
    0x477c340: [0x46eadc, 0x6496df0, 0x64dfa40, 0x46e84e],
    0x477dd40: [0x459fb0, 0x45a0c0, 0x46e7c4, 0x4773140, 0x46e7c5, 0x64078f8,
                0x4773140, 0x46e7c2, 0x46e84d],
}
for adapter, inner in [(0x4769f70, 0x64e0120), (0x476a0f0, 0x4772eb0), (0x476a170, 0x477c270),
                       (0x4769ff0, 0x477c340), (0x476a070, 0x477dd40)]:
    OPERANDS[adapter] = [inner, 0x6496410, 0x43b857, 0x64df6f0, 0x7e13e7]


def resolve(im, units, fn, start, body, relocation, dest):
    off, k, add, (name, *_) = relocation
    require(add == -4 and displacement(start, body, off) == dest, f'operand {start:#x}+{off}')
    row = dict(offset=off, symbol=stable(name), operand=dest)
    if dest in DATA:
        require(k == 2 and read(im, dest, len(DATA[dest])) == DATA[dest], 'target data')
        units.literal(fn, off, DATA[dest])
        row['data'] = DATA[dest].hex()
    elif dest in TABLES:
        require(k == 2, 'table reference')
        row['slots'] = units.table(im, fn, off, dest)
    elif dest in SLOTS:
        target, fragment = SLOTS[dest]
        require(k == 9 and fragment in name and im.relative().get(dest, im.imports.get(dest)) == target,
                f'slot {dest:#x}')
        row['target'] = target
    else:
        require(k in (2, 4) and DIRECT[dest] in name, 'direct operand')
    return row


def method(units, fn, offset, index):
    obj, (_, sec, _, _, _) = units.referent(fn, offset)
    _, _, _, (n, *_) = list(obj.rela(sec))[index]
    (child,) = units.definitions[n.removeprefix('.text.')]
    return child[0], child[1][0]


def choose(im, u):
    pool = u.root('4Pool17try_acquire_owned')
    run = u.follow(pool, 168, '8LockSite3run')
    track = u.follow(run, 90, '13with_tracking')
    push = u.follow(track, 87, 'LocalKey')
    work = u.follow(track, 339, '8LockSite3run28')
    pop = u.follow(track, 937, 'lock_id..Pop')
    acquired = u.follow(work, 354, '13timed_acquire')
    new = u.root('11IpSemaphore3new')
    u.follow(new, 345, '6LockId3new')
    u.follow(work, 81, 'LocalKey')
    u.follow(work, 126, '10occurrence')
    u.literal(work, 148, WORKER)
    u.literal(work, 270, read(im, 0x432670, 58))
    require(work[0].data[u.symbol(work)[1]][165:169] == struct.pack('<I', len(WORKER)*2+1),
            'worker tag')
    fmt = u.follow(work, 192, 'Display$GT$3fmt')
    lock = u.follow(work, 214, DEBUG)
    stack = u.follow(work, 236, DEBUG)
    violations = u.follow(track, 231, DEBUG)
    popped = u.follow(pop, 390, DEBUG)
    lock_debug = u.follow(lock, 26, DEBUG)
    u.table(im, lock_debug, 113, 0x6496638)
    return [
        (0x4769f70, fmt), (0x476a0f0, lock), (0x476a170, stack), (0x4769ff0, violations),
        (0x476a070, popped), (0x4767320, method(u, fmt, 38, 1)), (0x4767420, method(u, fmt, 38, 2)),
        (0x477d230, u.follow(push, 280, '9from_iter')), (0x47733b0, method(u, lock_debug, 113, 0)),
        (0x477c270, u.follow(stack, 26, DEBUG)), (0x477c340, u.follow(violations, 26, DEBUG)),
        (0x477dd40, u.follow(popped, 26, DEBUG)), (0x4770f40, pool),
        (0x47707a0, u.root('drop_in_place$LT$tokio..sync..semaphore..OwnedSemaphorePermit$GT$')),
        (0x47710e0, new), (0x4774c50, run), (0x47849c0, acquired),
        (0x476c260, u.follow(acquired, 237, '5prune')), (0x154ce40, u.follow(acquired, 217, '7Cadence4tick')),
        (0x4787f20, pop), (0x476a390, push),
    ], [work, track]


# TPOFF32 (23) is a signed offset within static TLS, not a PC-relative
# displacement. Preserve it separately from the catalogue comparisons.
RNG_REFS = {
    0x64fff30: (2, 'RESEEDING_RNG_FORK_COUNTER', None),
    0x64e0980: (9, '11refill_wide', 0x5bba800),
    0x64e0988: (9, '19reseed_and_generate', 0x5bb9850),
    0x64e09a0: (9, '9drop_slow', 0x5bb99c0),
    0x5bb9340: (4, '16get_or_init_slow', None),
    0x64bd6e0: (2, 'anon', None),
    0x64e09a8: (9, '18panic_access_error', 0x5c9d1c0),
    0x63f0a50: (4, '_Unwind_Resume', None),
    0x64df4c0: (9, '16panic_in_cleanup', 0x1680cab),
}


def sampler(im, units, acquired):
    start, end = im.exact_fde(0x1562120)
    body = read(im, start, end-start)
    fn = units.follow(acquired, 942, '13sample_one_in')
    caller = acquired[0].data[units.symbol(acquired)[1]]
    require(caller[936:942] == bytes.fromhex('bf32000000e8'), 'rebuilt sample divisor')
    n, sec, _, size, _ = units.symbol(fn)
    obj = fn[0]
    code = obj.data[sec]
    require(len(body) == size, 'sampler extent')
    operands = [-0x4a0, -0x4a8, 0x64fff30, 0x64e0980, 0x64fff30, 0x64e0980, 0x64e0988,
                0x64e0988, 0x64e09a0, -0x4a8, 0x5bb9340, 0x64bd6e0, 0x64e09a8,
                0x64e09a0, 0x63f0a50, 0x64df4c0]
    occupied, fields = set(), []
    for relocation, dest in zip(obj.rela(sec), operands, strict=True):
        off, kind, addend, (name, *_) = relocation
        data = dict(offset=off, kind=kind, addend=addend, symbol=stable(name), operand=dest)
        field = set(range(off, off+4))
        require(not field & occupied and off + 4 <= size and code[off:off+4] == bytes(4), 'operand')
        occupied |= field
        if kind == 23:
            require('THREAD_RNG_KEY' in name and dest == -0x4a8 + addend
                    and struct.unpack_from('<i', body, off)[0] == dest, 'thread_rng TLS')
        else:
            expected, fragment, resolved = RNG_REFS[dest]
            require(kind == expected and fragment in name and addend == -4
                    and displacement(start, body, off) == dest, 'sampler reference')
            if resolved is not None:
                require(im.relative()[dest] == resolved, 'sampler target')
                data['target'] = resolved
            if dest == 0x64bd6e0:
                path, line, col = im.location(dest, im.relative())
                require((path, line, col) == ('library/std/src/thread/local.rs', 479, 25), 'TLS location')
                units.literal(fn, off, read(im, dest, 24))
                data['location'] = [path, line, col]
        fields.append(data)
    changed = [i for i, (a, b) in enumerate(zip(code, body)) if a != b]
    require(set(changed) <= occupied and size-len(occupied) == 405, 'sampler differences')
    # Check the divisor, both DIV paths and SETE against the authenticated bytes.
    require(body[0x153:0x176] == bytes.fromhex(
        '4c89f04809d848c1e820740a4c89f031d248f7f3eb074489f031d2f7f34885d20f94c0'), 'modulo gate')
    require(read(im, 0x4784c3b, 10) == bytes.fromhex('0f284424400f284c2450'), 'ignored result')
    return dict(start=start, end=end, symbol=stable(n), target=body.hex(), rebuilt=code.hex(),
                target_body_sha256=sha(body), source_body_sha256=sha(code), fields=fields,
                raw_difference_offsets=changed, raw_equal_bytes=size-len(changed),
                outside_fields=size-len(occupied)), units.follow(fn, 335, '9drop_slow')


def check(directory):
    from verify import cstring

    im = load_image()
    symbols = im.named['.dynsym']['offset']
    strings = im.named['.dynstr']['offset']
    im.imports = {p: cstring(im.blob, strings + struct.unpack_from('<I', im.blob, symbols + i*24)[0])
                  for p, k, _, i in im.relocations() if k == 6}
    units = Units(directory)
    selected, outlined = choose(im, units)
    draws, release = sampler(im, units, dict(selected)[0x47849c0])
    selected.append((0x5bb99c0, release))
    report = dict(target_sha256=SHA256, diagnostics=native(im), sampler=draws, pools=pools(im), calls=callers(im),
                  sites=sites(im), object_edges=units.edges, records=[], outlined=[])
    chunks, offset, tested, redirected = [], 0, 0, 0
    for start, fn in selected + [(None, f) for f in outlined]:
        sym, sec, _, size, _ = units.symbol(fn)
        obj = fn[0]
        code = obj.data[sec]
        row = dict(symbol=stable(sym), source_offset=offset, source_size=size, source_body_sha256=sha(code))
        chunks.append(code.hex() + '\n')
        offset += size
        rel = list(obj.rela(sec))
        masks = [dict(offset=o, kind=k, addend=a) for o, k, a, _ in rel]
        row['relocations'] = masks
        if start is None:
            report['outlined'].append(row)
            continue
        _, end = im.exact_fde(start)
        body = read(im, start, end-start)
        row.update(start=start, end=end, target=body.hex(), target_body_sha256=sha(body), comparison=None)
        report['records'].append(row)
        if start not in OPERANDS and start not in (0x4770f40, 0x47707a0):
            if start == 0x476c260 and len(code) == len(body):
                row['comparison'] = compare(code, body, masks)
                require(row['comparison']['relocation_qualified'], 'changed registry pruning')
            else:
                require(len(code) != len(body), 'revisit unmatched extent')
            continue
        result = compare(code, body, masks)
        require(result['relocation_qualified'], f'mismatch at {start:#x}')
        row.update(comparison=result)
        if start in OPERANDS:
            row['bindings'] = []
            for r, dest in zip(rel, OPERANDS[start], strict=True):
                row['bindings'].append(resolve(im, units, fn, start, body, r, dest))
                bad = bytearray(body)
                bad[r[0]] ^= 1
                require(compare(code, bad, masks)['relocation_qualified'], 'mask extent')
                try:
                    resolve(im, units, fn, start, bad, r, dest)
                except ValueError:
                    redirected += 1
                else:
                    raise ValueError('redirection accepted')
        else:
            row['bindings'] = [binding(im, start, body, obj, r) for r in rel]
            if start == 0x4770f40:
                controls(im, start, obj, code, body, rel, masks)
        masked = {i for o, *_ in rel for i in range(o, o+4)}
        for i in range(size):
            if i not in masked:
                bad = bytearray(body)
                bad[i] ^= 1
                require(not compare(code, bad, masks)['relocation_qualified'], 'changed instruction')
                tested += 1
    report['summary'] = summarize([r['comparison'] for r in report['records'] if r['comparison']])
    report['controls'] = dict(unmasked=tested, redirected=redirected)
    return report, ''.join(chunks)


def expected(pruned):
    """The registry packet supersedes only the 682-byte prune comparison."""
    report = json.loads((HERE / 'records.json').read_text(encoding="utf-8"))
    raw = (HERE / 'rebuilt.hex').read_text(encoding="utf-8").splitlines(keepends=True)
    if pruned:
        directory = HERE.parent / 'RE-012-node115-ip-prune'
        current = json.loads((directory / 'records.json').read_text(encoding="utf-8"))['records'][0]
        rows = report['records'] + report['outlined']
        i, = (i for i, r in enumerate(rows) if r.get('start') == 0x476c260)
        previous = rows[i]
        require(previous['source_size'] == 682 and current['source_size'] == 851
                and current['start'] == previous['start'] and current['target'] == previous['target'],
                'registry comparison')
        delta = current['source_size'] - previous['source_size']
        for key in ('source_body_sha256', 'source_size', 'relocations', 'comparison'):
            previous[key] = current[key]
        for later in rows[i+1:]:
            later['source_offset'] += delta
        raw[i] = (directory / 'rebuilt.hex').read_text(encoding="utf-8").splitlines(keepends=True)[0]
        report['summary'] = summarize([r['comparison'] for r in report['records'] if r['comparison']])
    return json.dumps(report, indent=2) + '\n', ''.join(raw)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    result, data = check(args.directory)
    pruned = any(r['start'] == 0x476c260 and r['comparison'] for r in result['records'])
    contents = json.dumps(result, indent=2) + '\n'
    if args.write:
        require(not pruned, 'retain the original comparison, regenerate the registry packet separately')
        (HERE / 'records.json').write_text(contents, encoding="utf-8")
        (HERE / 'rebuilt.hex').write_text(data, encoding="utf-8")
    else:
        require((contents, data) == expected(pruned), 'diagnostic comparison differs')
    print(SHA256, result['summary'], result['controls'])
    print('Sampler outside catalogue', result['sampler']['raw_equal_bytes'], 'raw,',
          result['sampler']['outside_fields'], 'outside operands')
    for r in result['records']:
        print(hex(r['start']), r['end'] - r['start'], r['source_size'],
              r['comparison']['raw_equal_bytes'] if r['comparison'] else 'extent mismatch')
