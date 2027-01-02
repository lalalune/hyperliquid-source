#!/usr/bin/env python3
"""RE-009 #3910: owner evidence for 16 windows of node #115 that were registered as storage.

  verify.py              recompute evidence.json from the ELF, compare the compiled rmp bodies, check the proposal
  verify.py --controls   the same, then the negative controls
  verify.py --rebuild D  also compile harness/ against both rmp versions in directory D and compare with compiled.json
  verify.py --write      write evidence.json (with --rebuild: also compiled.json)

Static analysis only. The captured binary is read as data and never run; nothing that is compiled here is run.
"""
import argparse
import collections
import hashlib
import importlib.util
import json
import os
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SPEC = importlib.util.spec_from_file_location(
    'storage_owner_audit', ROOT / 'research/work-items/RE-009-i3910-storage-owner-audit/audit.py')
audit = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(audit)
own = audit.own
import capstone  # noqa: E402

FILES = (0x15024a0, 0x15028f0, 0x1505a50, 0x1535fd0)
BRANCH = {0x14ceaa0: 0x14ceac0, 0x3ef3790: 0x3ef37b0, 0x430a290: 0x430a2b0, 0x4671620: 0x4671640}
ROUTE = 0x2ddea30
CONTEXTS = (0x2ab4180, 0x2c99a40, 0x2df9560, 0x5a4cad0)
RMP = (0x25eaba0, 0x3d525a0, 0x57d0ec0)
VERSIONS = ('0.8.14', '0.8.15')
HASH_FILE = 'l1/src/abci/abci_hash.rs'
SHOW, REF = 'show_encode_error', 'ValueWriteErrorNtB6_5Debug3fmt'
LITERALS = ((0x4659f2, 0x465a39), (0x438840, 0x438861), (0x44b7f0, 0x44b838), (0x466ac0, 0x466ae3))
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
CS.detail = True


def operands(body, va):
    """Instructions with a rel32 or RIP-relative operand: (field offset, kind, destination)."""
    out = []
    for i in CS.disasm(bytes(body), va):
        at, end = i.address - va, i.address + i.size
        if '[rip' in i.op_str and i.disp_size:
            out.append((at + i.disp_offset, i.mnemonic, end + i.disp))
        elif i.op_str.startswith('0x') and i.imm_size == 4:
            out.append((at + i.imm_offset, i.mnemonic, int(i.op_str, 16)))
    return out


def masked(body, va):
    out = bytearray(body)
    for offset, _, _ in operands(body, va):
        out[offset:offset + 4] = bytes(4)
    return bytes(out)


def string_lengths(body, va):
    """Destination of each `lea rsi` -> the constant moved to edx right after it (a &str argument)."""
    out, last = {}, None
    for i in CS.disasm(bytes(body), va):
        if i.mnemonic == 'lea' and i.op_str.startswith('rsi, [rip'):
            last = i.address + i.size + i.disp
        elif last is not None and i.mnemonic == 'mov' and i.op_str.startswith('edx, '):
            out[last], last = int(i.op_str[5:], 0), None
    return out


class Target(audit.Graph):
    """The audit's reference graph, with the data references of every function kept as well."""

    def __init__(self):
        data = own.TARGET.read_bytes()
        super().__init__(data)
        rows, chunk = sorted(self.ends.items()), 400
        own._image = self.img
        with audit.multiprocessing.get_context('fork').Pool(4) as pool:
            parts = pool.map(own.decode, [rows[i:i + chunk] for i in range(0, len(rows), chunk)])
        self.refs = collections.defaultdict(set)
        for part in parts:
            for start, _, _, data_refs, _ in part:
                for r in data_refs:
                    self.refs[r].add(start)
        self.slots = collections.defaultdict(list)
        for place, value in self.img.relative.items():
            self.slots[value].append(place)

    def read(self, va, size):
        at = self.img.offset(va)
        return self.data[at:at + size]

    def body(self, start):
        return self.read(start, self.ends[start] - start)

    def users(self, start):
        """Functions that call `start`, take its address, or load a five-word descriptor that holds it."""
        found = {(c, 'code') for c in self.callers[start] | self.takers[start]}
        for slot in self.slots[start]:
            for back in (0x18, 0x20):
                found |= {(u, hex(slot - back)) for u in self.refs.get(slot - back, ())}
        return found

    def cites(self, start):
        return self.files.get(start, [])

    def location(self, start):
        """file:line:column of the first-party Locations a function references."""
        out = []
        for i in operands(self.body(start), start):
            va = i[2]
            if va in self.sources:
                line, column = struct.unpack('<II', self.read(va + 16, 8))
                out.append('%s:%d:%d' % (self.sources[va], line, column))
        return sorted(set(out))

    @property
    def sources(self):
        if not hasattr(self, '_sources'):
            self._sources = self.img.locations()
        return self._sources


def file_helpers(t):
    """Segment position, callers and neighbouring literals of the four file and shell helpers."""
    cited = audit.check_segment(t)
    database = sorted(a for a, f in t.files.items() if any(x.startswith('db/') for x in f))
    inside = [a for a in database if audit.LOW <= a <= audit.HIGH]
    if inside:
        raise ValueError('db code inside the base segment')
    out = {'segment': [hex(audit.LOW), hex(audit.HIGH)], 'base_locations_in_segment': cited,
           'db_functions': [hex(a) for a in database], 'windows': {}, 'literal_runs': []}
    for start in FILES:
        if not audit.LOW <= start <= audit.HIGH:
            raise ValueError('outside the segment ' + hex(start))
        callers = sorted(t.callers[start])
        base = [c for c in callers if t.cites(c) and audit.is_base(t.cites(c))]
        out['windows'][hex(start)] = {
            'callers': len(callers),
            'callers_in_segment': [hex(c) for c in callers if audit.LOW <= c <= audit.HIGH],
            'callers_citing_only_base': {hex(c): t.location(c) for c in base},
            'callers_citing_db': [hex(c) for c in callers if any(f.startswith('db/') for f in t.cites(c))],
            'calls_in_segment': [hex(a) for a in sorted(t.ends) if start in t.callers[a]
                                 and audit.LOW <= a <= audit.HIGH]}
    for low, high in LITERALS:
        run = [{'at': hex(r), 'users': [hex(u) for u in sorted(t.refs[r])][:6], 'user_count': len(t.refs[r])}
               for r in sorted(t.refs) if low <= r < high]
        out['literal_runs'].append({'low': hex(low), 'high': hex(high), 'refs': run,
                                    'text': t.read(low, high - low).decode('latin-1')})
    return out


def between_base(t, start, low, high):
    """True when literals only `start` uses lie between literals that only functions of the base segment use."""
    order = [(r, t.refs[r]) for r in sorted(t.refs) if low <= r < high]
    mine = [i for i, (_, users) in enumerate(order) if users == {start}]
    if not mine or mine != list(range(mine[0], mine[-1] + 1)) or mine[0] == 0 or mine[-1] + 1 == len(order):
        return False
    sides = order[mine[0] - 1][1] | order[mine[-1] + 1][1] if mine[0] < 2 else \
        order[mine[-1] + 1][1] | order[mine[0] - 2][1]
    return all(audit.LOW <= u <= audit.HIGH and u != start for u in sides)


def climb(t, start, limit=12):
    """Follow users upwards until every chain reaches a function with first-party Locations."""
    parent, layer, ends = {start: None}, [start], collections.defaultdict(set)
    for _ in range(limit):
        following = []
        for f in layer:
            for u, how in sorted(t.users(f)):
                if u in parent:
                    continue
                parent[u] = (f, how)
                if t.cites(u) and t.cites(u) != ['base/src/u.rs']:
                    ends[tuple(t.cites(u))].add(u)
                else:
                    following.append(u)
        if not following:
            break
        layer = following
    else:
        raise ValueError('climb did not end')
    return parent, ends


def chain(parent, end):
    out = []
    while end is not None:
        step = parent[end]
        out.append(hex(end) + (' via ' + step[1] if step else ''))
        end = step[0] if step else None
    return out


def empty_branch(t):
    out = {}
    for create, visit in BRANCH.items():
        tables = sorted(p - 0x18 for p in t.slots[visit])
        if tables != sorted(p - 0x20 for p in t.slots[create]) or t.callers[create] or t.callers[visit]:
            raise ValueError('unexpected user of ' + hex(create))
        entry = {'create': hex(create), 'visit': hex(visit), 'descriptors': {}}
        for table in tables:
            size, align = struct.unpack('<QQ', t.read(table + 8, 16))
            readers = sorted(t.refs[table])
            entry['descriptors'][hex(table)] = {'size': size, 'align': align, 'readers': [hex(r) for r in readers]}
        parent, ends = climb(t, visit)
        good = sorted(e for files, starts in ends.items() if HASH_FILE in files for e in starts)
        entry['abci_hash_chains'] = [chain(parent, e) for e in good]
        entry['other_ends'] = {' '.join(f): sorted(map(hex, s)) for f, s in ends.items() if HASH_FILE not in f}
        entry['functions_in_climb'] = len(parent)
        out[hex(create)] = entry
    return out


def route(t):
    """The two 153-byte drops that each copy of the 0x26b0-byte context drop calls, in call order."""
    shape = masked(t.body(ROUTE), ROUTE)
    twins = sorted(s for s, e in t.ends.items() if e - s == len(shape) and masked(t.body(s), s) == shape)
    contexts = {}
    whole = masked(t.body(CONTEXTS[0]), CONTEXTS[0])
    for c in CONTEXTS:
        if masked(t.body(c), c) != whole:
            raise ValueError('context drops differ')
        calls = [(o, d) for o, name, d in operands(t.body(c), c) if name == 'call' and d in twins]
        contexts[hex(c)] = [[o, hex(d)] for o, d in calls]
    own_calls = [d for _, name, d in operands(t.body(ROUTE), ROUTE) if name in ('call', 'jmp') and d in t.ends]
    return {'twins': [hex(s) for s in twins], 'contexts': contexts,
            'callers': [hex(c) for c in sorted(t.callers[ROUTE])], 'callees': sorted(set(map(hex, own_calls))),
            'tree_drop_callers': [hex(c) for c in sorted(t.callers[0x247e4e0])]}


def rmp_users(t):
    out = {}
    for start in RMP:
        lengths = string_lengths(t.body(start), start)
        words = {va: t.read(va, n).decode() for va, n in lengths.items()}
        out[hex(start)] = {'callers': [hex(c) for c in sorted(t.callers[start])],
                           'pointer_slots': [hex(s) for s in t.slots[start]], 'strings': sorted(words.values())}
    names, data = {}, t.data
    base, offset, size = t.img.sections['.rodata']
    for word in (b'InvalidMarkerWrite', b'InvalidDataWrite'):
        at, users = data.find(word, offset), set()
        while 0 <= at < offset + size:
            users |= t.refs.get(at - offset + base, set())
            at = data.find(word, at + 1)
        names[word.decode()] = [hex(u) for u in sorted(users)]
    out['users_of_the_two_names'] = names
    return out


def evidence(t):
    windows = {hex(s): {'end': hex(t.ends[s]), 'sha256': hashlib.sha256(t.body(s)).hexdigest()}
               for s in sorted([*FILES, *BRANCH, *BRANCH.values(), ROUTE, *RMP])}
    return {'target': own.SHA, 'windows': windows, 'file_helpers': file_helpers(t),
            'empty_branch': empty_branch(t), 'route': route(t), 'rmp': rmp_users(t)}


class Built:
    """A compiled shared object: symbols, bytes and RELATIVE relocations."""

    def __init__(self, path):
        self.data = path.read_bytes()
        head, = struct.unpack_from('<Q', self.data, 32)
        count, = struct.unpack_from('<H', self.data, 56)
        self.load = []
        for i in range(count):
            kind, _, off, va, _, size, _, _ = struct.unpack_from('<IIQQQQQQ', self.data, head + i * 56)
            if kind == 1:
                self.load.append((va, off, size))
        text = subprocess.run(['nm', '-S', str(path)], capture_output=True, text=True, check=True).stdout
        self.symbols = {}
        for line in text.splitlines():
            m = re.match(r'([0-9a-f]{16}) ([0-9a-f]{16}) [tT] (\S+)$', line)
            if m:
                self.symbols[int(m[1], 16)] = (int(m[2], 16), m[3])

    def read(self, va, size):
        for base, off, length in self.load:
            if base <= va < base + length:
                return self.data[off + va - base:off + va - base + size]
        raise ValueError(hex(va))


def extract(path):
    """Bodies of the two Debug functions and what their operands reach."""
    built, out = Built(path), {}
    for va, (size, name) in sorted(built.symbols.items()):
        if name != SHOW and not (REF in name and '3rmp6encode' in name):
            continue
        body = built.read(va, size)
        lengths, fields = string_lengths(body, va), []
        for offset, kind, dest in operands(body, va):
            entry = {'offset': offset, 'kind': kind}
            if va <= dest < va + size:
                entry['local'] = dest - va
            elif dest in lengths:
                entry['text'] = built.read(dest, lengths[dest]).decode()
            elif dest in built.symbols:
                inner, symbol = built.symbols[dest]
                entry |= {'function': symbol, 'masked': masked(built.read(dest, inner), dest).hex()}
            else:
                entry['data'] = True
            fields.append(entry)
        out['error' if name == SHOW else 'value_write_error'] = {
            'symbol': name, 'size': size, 'body': body.hex(), 'fields': fields}
    if len(out) != 2:
        raise ValueError('expected two functions, found ' + str(list(out)))
    return out


def rebuild(folder):
    result = {}
    for version in VERSIONS:
        crate = folder / ('rmp-' + version)
        shutil.rmtree(crate, ignore_errors=True)
        shutil.copytree(HERE / 'harness', crate, ignore=shutil.ignore_patterns('locks'))
        manifest = (crate / 'Cargo.toml').read_text()
        (crate / 'Cargo.toml').write_text(manifest.replace('=0.8.14', '=' + version))
        shutil.copy(HERE / 'harness/locks' / (version + '.lock'), crate / 'Cargo.lock')
        subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '--quiet',
                        '--target-dir', str(crate / 'target')], cwd=crate, check=True,
                       env=os.environ | {'RUSTFLAGS': '-C symbol-mangling-version=v0'})  # type names in the symbols
        result[version] = extract(crate / 'target/release/libvalue_write_error_debug.so')
        shutil.rmtree(crate)
    return result


def compare(t, item, start):
    """(equal bytes outside operands, size, operand fields whose referent agrees, those left open, problems)."""
    body, target = bytes.fromhex(item['body']), t.body(start)
    if len(body) != len(target):
        return 0, len(target), 0, [], ['size']
    # The compiled function's own address does not matter for the mask: operand offsets are address free.
    mine, theirs = masked(body, 0x100000), masked(target, start)
    skip = {i for f in item['fields'] for i in range(f['offset'], f['offset'] + 4)}
    equal = sum(a == b for i, (a, b) in enumerate(zip(mine, theirs)) if i not in skip)
    problems = [] if mine == theirs else ['bytes']
    dests, agree, left = {o: d for o, _, d in operands(target, start)}, 0, []
    for f in item['fields']:
        dest = dests.get(f['offset'])
        if dest is None:
            problems.append('field %#x' % f['offset'])
        elif 'text' in f:
            word = f['text'].encode()
            if t.read(dest, len(word)) == word:
                agree += 1
            else:
                problems.append('text at %#x' % f['offset'])
        elif 'local' in f:
            if dest - start == f['local']:
                agree += 1
            else:
                problems.append('branch at %#x' % f['offset'])
        elif 'function' in f and dest in t.ends:
            if masked(t.body(dest), dest).hex() == f['masked']:
                agree += 1
            else:
                left.append(f['offset'])
        else:
            left.append(f['offset'])
    return equal, len(target) - len(skip), agree, left, problems


def check_rmp(t, compiled, show=print):
    bad = []
    callers = sorted({c for s in RMP for c in t.callers[s]})
    for version in VERSIONS:
        for name, starts in (('value_write_error', RMP), ('error', callers)):
            for start in starts:
                equal, total, agree, left, problems = compare(t, compiled[version][name], start)
                show('rmp %s %-17s %#x: %d of %d bytes outside operands equal, %d operand referents agree, open at %s%s'
                     % (version, name, start, equal, total, agree, ' '.join('+%#x' % o for o in left) or 'none',
                        ' ' + ' '.join(problems) if problems else ''))
                if problems:
                    bad.append((version, name, hex(start), problems))
    return bad


def conclusions(t, ev):
    """The binary facts each proposed owner rests on. Raises on the first that fails."""
    def need(ok, text):
        if not ok:
            raise ValueError(text)
        print('ok  ' + text)
    w = ev['file_helpers']['windows']
    need(not any(audit.LOW <= int(a, 16) <= audit.HIGH for a in ev['file_helpers']['db_functions']),
         '%d functions cite db/src and none lies in the base run %#x..%#x'
         % (len(ev['file_helpers']['db_functions']), audit.LOW, audit.HIGH))
    need('0x1561970' in w['0x1535fd0']['callers_citing_only_base'] and '0x1561970' in w['0x1535fd0']['callers_in_segment'],
         '0x1535fd0 is called by 0x1561970 inside the run, which cites base/src/shell.rs')
    need(any('base/src/fu.rs' in x for x in w['0x1505a50']['callers_citing_only_base']['0x2b27960']),
         '0x1505a50 is called by 0x2b27960, which cites only base/src/fu.rs')
    need('0x1505a50' in w['0x15024a0']['callers_in_segment'] and len(w['0x15024a0']['callers_in_segment']) > 4,
         '0x15024a0 is called by 0x1505a50 and by the typed writers inside the run')
    need(between_base(t, 0x15028f0, 0x4659f4, 0x465a39),
         'the literals "-R", "-al", "cp" of 0x15028f0 are packed between literals of base file helpers')
    for create, e in ev['empty_branch'].items():
        need(e['abci_hash_chains'] and all(d['size'] == 0 and d['readers'] for d in e['descriptors'].values()),
             '%s and %s: %d descriptors, every reader decoded, chains reach %s'
             % (create, e['visit'], len(e['descriptors']), HASH_FILE))
        need(not any(x.startswith('db/') for f in e['other_ends'] for x in f.split()),
             create + ': no chain ends in a function that cites db/src')
    r = ev['route']
    need(len({tuple(o for o, _ in calls) for calls in r['contexts'].values()}) == 1 and
         hex(ROUTE) in [d for _, d in r['contexts']['0x2df9560']] and r['callers'] == ['0x2df9560'],
         '0x2ddea30 has one caller, 0x2df9560, and its three copies call the same shape at the same offsets')
    names = ev['rmp']['users_of_the_two_names']
    need(names['InvalidMarkerWrite'] == [hex(s) for s in RMP] and names['InvalidDataWrite'] == [hex(s) for s in RMP],
         'only the three Debug bodies load "InvalidMarkerWrite" or "InvalidDataWrite"')


def check_proposal(t, show=print):
    """Each edit names a live window; its present owner must be the old or the proposed one."""
    edits = json.loads((HERE / 'proposed-registry.json').read_text())['edits']
    live = {w['id']: w for w in own.load_registry(ROOT)['windows'] if w['target'] == 'node115'}
    state = collections.Counter()
    for e in edits:
        w = live[e['window_id']]
        assert w['start'] == int(e['start'], 16) and w['end'] == t.ends[w['start']], e['window_id']
        now = (w['component'], w.get('dependency'))
        old, new = (e['old']['component'], e['old']['dependency']), (e['new']['component'], e['new']['dependency'])
        assert now in (old, new), (e['window_id'], now)
        state['applied' if now == new else 'not applied'] += 1
    assert len(edits) == 16
    show('proposal: 16 windows, ' + ', '.join('%d %s' % (n, k) for k, n in sorted(state.items())))


def controls(t, compiled):
    def reject(name, fails):
        print(('rejected  ' if fails else 'ACCEPTED  ') + name)
        assert fails, name
    item = json.loads(json.dumps(compiled['0.8.14']['value_write_error']))
    body = bytearray.fromhex(item['body'])
    body[0x16] ^= 1
    reject('one changed byte outside the operands of the compiled rmp body',
           compare(t, item | {'body': body.hex()}, RMP[0])[4] == ['bytes'])
    other = json.loads(json.dumps(item))
    next(f for f in other['fields'] if f.get('text') == 'InvalidDataWrite')['text'] = 'InvalidDataWritf'
    reject('another variant name in the compiled rmp body', any('text' in p for p in compare(t, other, RMP[0])[4]))
    reject('the rmp body against another 326-byte function', bool(compare(t, item, same_size(t, 326, RMP))[4]))
    reject('the literal rule for 0x1697b60, a function without literals in that run',
           not between_base(t, 0x1697b60, 0x4659f4, 0x465a39))
    reject('the literal rule for 0x15028f0 in the run of 0x1535fd0', not between_base(t, 0x15028f0, 0x466ac0, 0x466ae3))
    _, ends = climb(t, 0x5b0d4b0)
    reject('the state-hash climb from the storage route drop 0x5b0d4b0', not any(HASH_FILE in f for f in ends))
    reject('the base run rule for a db function', not audit.LOW <= 0x1692ca0 <= audit.HIGH)


def same_size(t, size, skip):
    return next(s for s, e in sorted(t.ends.items()) if e - s == size and s not in skip)


def main():
    p = argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument('--write', action='store_true')
    p.add_argument('--controls', action='store_true')
    p.add_argument('--rebuild', type=Path)
    a = p.parse_args()
    t = Target()
    ev = json.loads(json.dumps(evidence(t)))
    paths = HERE / 'evidence.json', HERE / 'compiled.json'
    if a.rebuild:
        a.rebuild.mkdir(parents=True, exist_ok=True)
        fresh = rebuild(a.rebuild.resolve())
        if a.write:
            paths[1].write_text(json.dumps(fresh, indent=1) + '\n')
        kept = json.loads(paths[1].read_text())
        for v in VERSIONS:
            for k in ('value_write_error', 'error'):
                assert fresh[v][k]['size'] == kept[v][k]['size']
                assert masked(bytes.fromhex(fresh[v][k]['body']), 0x100000) == \
                    masked(bytes.fromhex(kept[v][k]['body']), 0x100000), (v, k)
        print('rebuilt with cargo 1.95.0 against rmp ' + ' and '.join(VERSIONS) + ': same bodies as compiled.json')
    if a.write:
        paths[0].write_text(json.dumps(ev, indent=1) + '\n')
    assert json.loads(paths[0].read_text()) == ev, 'evidence.json differs from the recomputed evidence'
    print('evidence.json equals the evidence recomputed from the ELF')
    conclusions(t, ev)
    compiled = json.loads(paths[1].read_text())
    assert not check_rmp(t, compiled)
    check_proposal(t)
    if a.controls:
        controls(t, compiled)
    print('OK')


if __name__ == '__main__':
    main()
