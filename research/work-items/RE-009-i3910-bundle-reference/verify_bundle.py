"""RE-009 #3910. Independently place the 825-byte core DB home guard at known coordinates."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import re
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
WORK = Path('research/work-items')
sys.path.insert(0, str(WORK / 'RE-009-i3910-a-snapshot-vectors'))
from verify import SHA, Image, check, rel32, sha

GUARD = 0x5a007c0
EVM = 0x44699c0
CORE = 0x57c6530
SHARD = 0x1696db0
PIN = '5a8dd2bcae9754ab69a95107be844da4539a318b'
DIFFERENCES = [0x5a, 0x95, 0x102, 0x143, 0x1c9, 0x2bf, 0x2c6]


def only(items):
    rows = list(items)
    check(len(rows) == 1, f'expected one candidate, found {len(rows)}')
    return rows[0]


def nearest(items, anchor):
    ordered = sorted(items, key=lambda x: abs(x - anchor))
    check(ordered and (len(ordered) == 1 or abs(ordered[0] - anchor) < abs(ordered[1] - anchor)),
          'no unique nearest candidate')
    return ordered[0]


def controls(body, target):
    check(body == target and body != target[1:] and body != target[:-1], 'length or byte mismatch')
    damage = bytearray(target)
    for i in range(len(target)):
        damage[i] ^= 1
        check(damage != body, 'missed mutation')
        damage[i] ^= 1
    return len(target)


def bind(row, base, choices):
    out = bytearray.fromhex(row['raw'])
    last = 0
    for p, k, add, _ in row['fields']:
        check(k in (2, 4, 9) and add == -4 and p >= last and out[p:p+4] == bytes(4), 'RELA form')
        struct.pack_into('<i', out, p, choices[p] + add - base - p)
        last = p + 4
    check(set(choices) == {p for p, *_ in row['fields']}, 'unbound field')
    return bytes(out)


def erase(img, fill):
    seg = img.sections['.text']
    off = seg['offset'] + GUARD - seg['address']
    f = img.frames[GUARD]
    n = f['end'] - GUARD
    check(n == 825, 'guard extent')
    buf = bytearray(img.data)
    buf[off:off+n] = bytes([fill])*n
    for section, ref, length in [('.eh_frame', 'fde', 84), ('.gcc_except_table', 'lsda', 56)]:
        other = img.sections[section]
        pos = other['offset'] + f[ref] - other['address']
        buf[pos:pos+length] = bytes([fill])*length
    img.data = bytes(buf)


class Scan:
    def __init__(self, img, sections):
        self.img, self.comp = img, sections
        self.sizes = defaultdict(list)
        for a, f in img.frames.items():
            if a >= img.frames[GUARD]['end'] or f['end'] <= GUARD:
                self.sizes[f['end'] - a].append(a)
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.md.detail = True
        self.cache, self.matches, self.reads = {}, {}, {}
        self.choices, self.evidence = {}, {}
        self.got = defaultdict(list)
        self.symbols = {}
        self.imports = {}
        for p, item, v in img.relas('.rela.dyn'):
            if item & 0xffffffff == 6:
                name = img.symbol(item >> 32, True)[0]
                self.imports[p] = name
        got = img.sections['.got']
        for addr, dest in img.got.items():
            if got['address'] <= addr < got['address'] + got['size']:
                self.got[dest].append(addr)
        for w in json.loads((HERE / 'witnesses.json').read_bytes()):
            a = w['start']
            check(img.frames[a]['end'] == w['end'] and sha(self.text(a)) == w['target_body_sha256'],
                  'registered helper changed')
            self.symbols[w['label'].split()[-1]] = a
        check(len(self.symbols) == 18, 'witness count')

    def raw(self, role):
        return bytes.fromhex(self.comp[role]['raw'])

    def text(self, a):
        n = self.img.frames[a]['end'] - a
        check(a in self.sizes[n], 'attempted guard read')
        return self.img.read('.text', a, n)

    def ops(self, a):
        if a not in self.cache:
            raw = self.text(a)
            ops = list(self.md.disasm(raw, a))
            check(sum(op.size for op in ops) == len(raw), 'decode at ' + hex(a))
            self.cache[a] = {op.address - a: op for op in ops}
        return self.cache[a]

    def edge(self, a, p):
        def has(op):
            if op.disp_size == 4 and '[rip ' in op.op_str:
                return op.address - a + op.disp_offset == p
            if op.bytes[0] in (0xe8, 0xe9) and op.imm_size == 4:
                return op.address - a + op.imm_offset == p
            return False
        op = only(op for op in self.ops(a).values() if has(op))
        dest = rel32(self.text(a), a, p)
        self.reads[hex(a+p)] = [hex(a), hex(op.address), bytes(op.bytes).hex(), hex(dest)]
        return dest

    def funcs(self, role):
        if role not in self.matches:
            raw = self.raw(role)
            pieces, last = [], 0
            for p, k, a, _ in self.comp[role]['fields']:
                check(k in (2, 4, 9) and a == -4 and last <= p and raw[p:p+4] == bytes(4),
                      'function field ' + role)
                pieces.append((last, raw[last:p]))
                last = p + 4
            pieces.append((last, raw[last:]))
            pieces.sort(key=lambda x: -len(x[1]))
            hits = []
            for addr in self.sizes[len(raw)]:
                code = self.text(addr)
                if all(code[p:p+len(piece)] == piece for p, piece in pieces):
                    hits.append(addr)
            self.matches[role] = sorted(hits)
        return self.matches[role]

    def occurrences(self, section, body):
        s = self.img.sections[section]
        data = self.img.read(section, s['address'], s['size'])
        offset = 0
        while (offset := data.find(body, offset)) >= 0:
            yield offset + s['address']
            offset += 1

    def literal(self, role):
        return only(self.occurrences('.rodata', self.raw(role)))

    def locations(self, role):
        value = self.raw(role)
        name = self.raw(role + '_file')
        check(len(value) == 24 and value[:8] == bytes(8) and
              struct.unpack('<Q', value[8:16])[0] == len(name) and
              [name.decode(), *struct.unpack('<II', value[16:])] == self.comp[role]['location'],
              'compiled location')
        return [a for a in self.occurrences('.data.rel.ro', value) if a in self.img.got and
                self.img.read('.rodata', self.img.got[a], len(name)) == name]

    def vtables(self, role, names):
        raw, edges = self.raw(role), self.comp[role]['fields']
        check(all((k, add) == (1, 0) and raw[p:p+8] == bytes(8) for p, k, add, _ in edges),
              'vtable method relocations')
        expect = {p: self.funcs(n) for (p, *_), n in zip(edges, names, strict=True)}
        return [a for a in self.occurrences('.data.rel.ro', raw)
                if {i for i in range(0, len(raw), 8) if a+i in self.img.got} == set(expect)
                and all(self.img.got[a+p] in values for p, values in expect.items())]

    def external(self, name):
        if name in self.symbols:
            return only(self.got[self.symbols[name]])
        if name == '_Unwind_Resume':
            plt = self.img.sections['.plt']
            choices = []
            for va in range(plt['address'], plt['address'] + plt['size'], 16):
                raw = self.img.read('.plt', va, 6)
                if raw[:2] == b'\xff\x25' and self.img.imports.get(rel32(raw, va, 2)) == name:
                    choices.append(va)
            return only(choices)
        return only(t for t, n in self.imports.items() if n == name)

    def check_code(self, role, address, specific):
        choices = {p: specific[p] if p in specific else self.external(s)
                   for p, k, _, s in self.comp[role]['fields']}
        check(specific.items() <= choices.items(), 'missing operand')
        raw = bind(self.comp[role], address, choices)
        check(raw == self.text(address), 'failed helper ' + role)
        for p, dest in choices.items():
            check(self.edge(address, p) == dest, 'helper decode')
        self.evidence.setdefault('helpers', {})[role + '@' + hex(address)] = dict(
            sha256=sha(raw), size=len(raw), operands={hex(k): hex(v) for k, v in choices.items()})


def linked_config(s):
    # Determine the slot from two directory routines and the constructor. Resolve
    # its single initial absolute relocation using the compiled initializer.
    edge, got = s.edge, s.img.got
    first, second, ctor = 0x16928b0, 0x16929b0, 0x4e33ef0
    slot = edge(first, 0x11)
    check(slot == edge(second, 0x11) == edge(ctor, 0x54) ==
          edge(0x57c58d0, 0x1b7) == edge(0x57c5cf0, 0x1b7), 'config users')
    for base in (first, second):
        ops = s.ops(base)
        check(ops[0x15].op_str == 'eax, dword ptr [r14 + 0x50]' and
              ops[0x21].op_str == 'r14, 0x18', 'once test and path')
    init = only(s.funcs('init'))
    cell = only(k for k, v in got.items() if v == init)
    check(got[slot] == cell and only(s.got[cell]) == slot, 'unique cell/slot')
    raw = s.raw('config')
    check(len(raw) == 88 and raw[80:84] == struct.pack('<I', 3) and
          [(p, k, a) for p, k, a, _ in s.comp['config']['fields']] == [(0, 1, 0)] and
          [p for p in range(0, len(raw), 8) if cell+p in got] == [0], 'LazyLock layout')
    controls(raw, s.img.read('.data', cell, len(raw)))
    refs = {0x1a: 'home_dir', 0x33: 'cham_dir', 0xaa: 'read_conf'}
    related = {p: only(s.funcs(k)) for p, k in refs.items()}
    functions = {p: only(s.got[v]) for p, v in related.items()}
    display = nearest(s.funcs('display'), init)
    functions.update({0x73: display, 0x108: display, 0x7f: s.literal('dir_template'),
                      0x114: s.literal('config_template'), 0x11b: only(s.locations('config_loc')),
                      0xfc: nearest(s.funcs('io_error'), init)})
    s.check_code('init', init, functions)
    check(s.ops(init)[0x28].op_str == 'r15, rsp' and s.ops(init)[0x2b].op_str == 'rdi, r15'
          and s.ops(init)[0xc0].op_str == 'xmm0, xmmword ptr [rsp]' and
          s.ops(init)[0xc4].op_str == 'xmmword ptr [r14 + 0x18], xmm0' and
          s.ops(init)[0xce].op_str == 'qword ptr [r14 + 0x28], rcx', 'cham_dir return storage')
    s.evidence['config'] = dict(slot=hex(slot), address=hex(cell), initial_state=3, size=len(raw),
                                initializer=hex(init), sha256=sha(raw),
                                related={refs[p]: hex(dest) for p, dest in related.items()})
    table, location = edge(first, 0xbc), edge(first, 0xc3)
    check(table == edge(second, 0xbc) == edge(ctor, 0x302) and
          location == edge(second, 0xc3) == edge(ctor, 0x309) and
          edge(first, 0xd3) == edge(second, 0xd3) == edge(ctor, 0x319), 'lazy access')
    check(table in s.vtables('once_table', ('shim', 'closure')) and
          location in s.locations('once_loc'), 'Once vtable or Location')
    poison = nearest(s.locations('once_error_loc'), location)
    for offset, role in ((24, 'shim'), (32, 'closure')):
        s.check_code(role, got[table+offset], {86: poison})
    direct, borrowed = edge(first, 0x2d), edge(ctor, 0xab)
    custom = edge(ctor, 0xbe)
    check(direct == edge(second, 0x2d) == edge(ctor, 0x70) and
          borrowed == edge(0x5a2edc0, 22) == edge(0x44dbed0, 22) and
          custom == edge(0x5a2edc0, 41) == edge(0x44dbed0, 41) and
          s.img.read('.rodata', custom, 2) == s.raw('custom'), 'display dispatch')
    s.check_code('display', direct, {})
    s.check_code('borrowed', borrowed, {})
    return dict(config=slot, display=direct, borrowed=borrowed, custom=custom,
                default=s.literal('default'), once_table=table, once_loc=location)


def linked_writer(s):
    # Disjoint string format operations on both sides of the held-out address.
    edge, got = s.edge, s.img.got
    groups = ((0x59f73d0, 0x141f, 0x1cdb), (0x5a11d90, 0x19f, 0x665),
              (0x5a124d0, 0x19b, 0x5f5))
    refs = {(edge(t, v), edge(t, p), edge(t, p+7), edge(t, p+14), edge(t, p+30))
            for t, v, p in groups}
    writer, fmt_error, error_table, string_loc, unwrap = only(refs)
    roles = ['drop', 'write_str', 'write_char', 'write_fmt']
    candidates = s.vtables('writer', roles)
    check(writer in candidates and s.raw('writer') == s.raw('writer_peer') and
          got[writer+24] == nearest(s.funcs('write_str'), GUARD) and
          got[writer+32] == nearest(s.funcs('write_char'), GUARD), 'String vtable candidates')
    check(struct.unpack('<6Q', s.raw('writer')) == (0, 24, 8, 0, 0, 0), 'String size/align')
    write_fmt = got[writer+40]
    peer = edge(write_fmt, 9)
    check(peer != writer and peer in candidates and got[peer+40] == write_fmt,
          'write_fmt secondary vtable')
    reserve = nearest(s.funcs('reserve'), got[writer+24])
    check(reserve == edge(0x5a015b0, 0x300) == edge(0x5a018c0, 0x1a2), 'reserve users')
    grow = nearest(s.funcs('grow'), reserve)
    s.check_code('reserve', reserve, {96: grow})
    s.check_code('grow', grow, {})
    s.check_code('write_fmt', write_fmt, {9: peer})
    for t in (writer, peer):
        s.check_code('drop', got[t], {})
        s.check_code('write_str', got[t + 24], {95: reserve})
        s.check_code('write_char', got[t + 32], {113: reserve})
    check(error_table in s.vtables('error_table', ['error_debug']) and
          string_loc in s.locations('string_loc') and string_loc == writer + 48 and
          s.img.read('.rodata', fmt_error, len(s.raw('fmt_error'))) == s.raw('fmt_error'),
          'format failure values')
    dbg = got[error_table+24]
    err = edge(dbg, 14)
    check(s.img.read('.rodata', err, len(s.raw('error_text'))) == s.raw('error_text'),
          'error literal')
    s.check_code('error_debug', dbg, {14: err})
    s.evidence['writers'] = {hex(t): {role: hex(got[t+off])
                                        for role, off in zip(roles, (0, 24, 32, 40))}
                             for t in (writer, peer)}
    s.choices['writer'] = candidates
    return dict(writer=writer, fmt_error=fmt_error, error_table=error_table, string_loc=string_loc,
                unwrap=unwrap)


def linked_pattern(s, writer):
    # The two #115 instances differ in their address fields. Determine which
    # one accompanies this group from code layout and the independent EVM guard.
    edge = s.edge
    matches = s.funcs('pattern')
    check(len(matches) == 2 and s.comp['pattern']['unit'] == s.comp['guard']['unit'] ==
          s.comp['writer']['unit'] and '7Pattern15is_contained_in' in s.comp['pattern']['symbol'],
          'local Pattern instance')
    entry = nearest(matches, GUARD)
    sibling = edge(EVM, 0xea)
    check(sibling == nearest(matches, EVM) and sibling != entry and
          entry == nearest(matches, s.img.got[writer+24]), 'paired guards')
    s.choices['pattern'] = matches
    values = {}
    for p, k, add, label in s.comp['pattern']['fields']:
        if k == 2:
            role = only(key for key, r in s.comp.items()
                        if key.startswith('pattern_loc_') and r['symbol'] == label)
            values[p] = nearest(s.locations(role), writer)
        if k == 4:
            check('simd_contains' in label, 'SIMD edge')
            values[p] = nearest(s.funcs('simd'), entry)
    check(len(set(values.values())) == 6 and len(s.comp['pattern']['fields']) == 25,
          'five Location objects and one SIMD implementation')
    s.check_code('pattern', entry, values)
    s.check_code('simd', nearest(s.funcs('simd'), entry), {})
    return entry


def shard_data(s, writer):
    edge = s.edge
    names = [s.raw('shard' + str(i)) for i in range(3)]
    check(names == [s.raw('exchange'), s.raw('rpc'), b'EvmState'] ==
          [b'Exchange', b'Rpc', b'EvmState'], 'shard order')
    texts = [edge(SHARD, off) for off in (0x27, 0x12, 0x3c)]
    check([s.img.read('.rodata', a, len(n)) for a, n in zip(texts, names)] == names and
          edge(SHARD, 32) == edge(SHARD, 53) == edge(SHARD, 74) == edge(EVM, 0xc5),
          'Display shard operands')
    debug = nearest(s.funcs('debug'), GUARD)
    sizes, table = edge(debug, 6), edge(debug, 17)
    check(s.img.read('.rodata', sizes, 24) == s.raw('debug_sizes'), 'Debug sizes')
    for i, (offset, k, add, label) in enumerate(s.comp['debug_names']['fields']):
        check((offset, k, add) == (4*i, 2, 4*i), 'relative names')
        relative = struct.unpack('<i', s.img.read('.rodata', table+offset, 4))[0]
        check(s.img.read('.rodata', table+relative, len(names[i])) == names[i], 'Debug names')
    s.check_code('debug', debug, {6: sizes, 17: table})
    message = s.literal('message')
    check(s.raw('message') == b'$db_home contains db_bundle in path: \xc0\0' and
          message == edge(EVM, 0x1a0), 'compiled message')
    candidates = s.locations('home_loc')
    check(s.comp['home_loc']['location'] == ['db/src/db_home.rs', 85, 13] and
          len(candidates) == 2, 'panic coordinate')
    location = nearest(candidates, writer)
    check({edge(EVM, 0x1a7), location} == set(candidates), 'sibling Location')
    s.choices['home_loc'] = candidates
    return dict(exchange=texts[0], rpc=texts[1], debug=debug, message=message, home_loc=location)


def predict(img, compiler):
    s = Scan(img, compiler)
    check(s.edge(CORE, 176) == GUARD and s.edge(0x4524660, 173) == EVM,
          'constructor dispatch')
    names = linked_config(s)
    refs = linked_writer(s)
    unwrap = refs.pop('unwrap')
    names.update(refs)
    names.update(shard_data(s, names['writer']))
    names['pattern'] = linked_pattern(s, names['writer'])
    bindings, labels = {}, {}
    for p, k, add, label in compiler['guard']['fields']:
        if (k == 9 and 'STATIC_CONFIG' not in label) or label == '_Unwind_Resume':
            key = label
            bindings[p] = s.external(label)
        else:
            key = only(role for role in names
                       if label in (compiler[role]['symbol'], compiler[role]['section']))
            bindings[p] = names[key]
        labels[p] = key
    check(set(names) <= set(labels.values()) and
          bindings[0x22d] == bindings[0x257] == unwrap and
          bindings[0x71] == bindings[0xac] == s.edge(EVM, 0x64) and
          bindings[0x11e] == bindings[0x1a8] == s.edge(EVM, 0xc5) and
          bindings[0x2d1] == s.edge(EVM, 0x1b2) and
          bindings[0x28a] == s.edge(0x16928b0, 0xd3) and
          bindings[0x15e] == s.edge(0x5a124d0, 0x643) == s.edge(EVM, 0x105), 'sysroot slots')
    check([labels[p] for p in DIFFERENCES] ==
          ['writer']*3 + ['pattern']*2 + ['message', 'home_loc'], 'focus')
    # The two direct tests take the shard as pattern and home as haystack.
    check([p for p, k, *_ in compiler['guard']['fields'] if k == 4] == [323, 457, 821],
          'direct calls')
    placed = bind(compiler['guard'], GUARD, bindings)
    s.evidence.update(witnesses=s.reads, alternatives={k: list(map(hex, v)) for k, v in s.choices.items()},
                      disjoint_hits={k: list(map(hex, v)) for k, v in s.matches.items()})
    return bindings, labels, placed, s.evidence


def frame_record(img, addr):
    n = struct.unpack('<I', img.read('.eh_frame', addr, 4))[0] + 4
    return img.read('.eh_frame', addr, n)


def unwind(img, role, addr, row):
    f = img.frames[addr]
    check(f['end']-addr == len(bytes.fromhex(row['raw'])), 'unwind extent')
    cie, fde, tab = f['cie'], f['fde'], f['lsda']
    c, d, t = [bytearray.fromhex(row[key]) for key in ('cie', 'fde', 'lsda')]
    check(d[8:12] == bytes(4) and bool(tab) == bool(t), 'frame form')
    struct.pack_into('<Ii', d, 4, fde + 4 - cie, addr - fde - 8)
    if tab:
        personality = only(k for k, v in img.got.items() if v == 0x5cad7b0)
        check(c[19:23] == d[17:21] == bytes(4), 'unwind fields')
        struct.pack_into('<i', c, 19, personality - cie - 19)
        struct.pack_into('<i', d, 17, tab - fde - 17)
        controls(t, img.read('.gcc_except_table', tab, len(t)))
    controls(c, frame_record(img, cie))
    actual = frame_record(img, fde)
    controls(d, actual)
    return dict(role=role, start=hex(addr), cie=hex(cie), fde=hex(fde), lsda=hex(tab) if tab else None,
                cie_bytes=len(c), fde_bytes=len(d), lsda_bytes=len(t), cie_sha256=sha(c),
                fde_sha256=sha(d), lsda_sha256=sha(t) if tab else None, placed_fde=d.hex())


def check_prior(img, raw, code, row, bindings, labels):
    prior = json.loads((HERE / 'prior.json').read_bytes())
    after = json.loads((HERE / 'review.json').read_bytes())
    before = prior['fields']
    check(prior['commit'] == PIN and before['start'] == after['start'] == hex(GUARD) and
          before['bytes'] == after['bytes'] == len(raw) == len(code) == 825 and
          before['sha256'] == after['sha256'] == sha(raw), 'same unrelocated guard')
    fields, corrections = [], []
    for left, right, rela in zip(before['fields'], after['fields'], row['fields'], strict=True):
        p, k, add, name = rela
        dest = img.got[bindings[p]] if k == 9 else bindings[p]
        value = name if name == '_Unwind_Resume' else hex(dest)
        check(all((f['offset'], f['kind'], f['delta'], f['to']) == (p, k, 0, value)
                  for f in (left, right)), 'classifier operand')
        if left['class'] != right['class']:
            corrections.append(p)
        fields.append(dict(offset=p, kind=k, addend=add, symbol=name, role=labels[p],
                           placed=hex(bindings[p]), resolved=value,
                           old=left['class'], new=right['class']))
    check(len(fields) == 38 and corrections == DIFFERENCES and
          [int(v[0], 16) for v in prior['differences']] == corrections, 'seven differences')
    check(Counter(v['new'] for v in fields) ==
          dict(code=13, data=13, location=4, symbol=7, cell=1), 'classifier results')
    check(after['fields'][0]['compiled']['cell'].endswith('13STATIC_CONFIG') and
          before['fields'][0]['compiled']['cell'].endswith('GLOBAL_HOME'), 'config type')
    old = {v['offset']: v['compiled'] for v in before['fields']}
    new = {v['offset']: v['compiled'] for v in after['fields']}
    check(old[0x143]['size'] == old[0x1c9]['size'] == 81 and
          new[0x143]['size'] == new[0x1c9]['size'] == 2437 and
          new[0x143]['function'].endswith('7Pattern15is_contained_in'), 'actual pattern')
    check(old[0x2c6]['location'] == ['app/src/main.rs', 34, 13] and
          new[0x2c6]['location'] == ['db/src/db_home.rs', 85, 13] and
          bytes.fromhex(old[0x2bf]['data']) == b'\x1bdb_home contains db_bundle \xc0\0' and
          bytes.fromhex(new[0x2bf]['data']) == b'$db_home contains db_bundle in path: \xc0\0',
          'template correction')
    check(all(new[p]['pointers'] == [0, 24, 32, 40] and new[p]['data'] == old[p]['data']
              for p in (0x5a, 0x95, 0x102)), 'same vtable literal, methods compared separately')
    src = prior['prior_source']
    earlier = Path(src['path']).read_bytes()[src['offset']:src['offset'] + src['length']]
    check(earlier == code and sha(earlier) == src['body_sha256'], 'Wave 2 baseline')
    return fields


def export(path):
    canonical = json.loads((HERE / 'compiler.json').read_bytes())
    fresh = json.loads(path.read_bytes())
    names, inverse = {}, {}

    def plain(name):
        name = re.sub(r'17h[0-9a-f]{16}E', '17hE', name)
        name = re.sub(r'\.llvm\.\d+', '.llvm.N', name)
        if name.startswith('.rodata..Lswitch.table.') and 'RocksDbShard' in name:
            name = re.sub(r'\.\d+\.rel$', '.N.rel', name)
        return re.sub(r'anon\.[0-9a-f]{32}\.', 'anon.H.', name)

    def label(a, b):
        check(plain(a) == plain(b) and names.setdefault(a, b) == b and inverse.setdefault(b, a) == a,
              'compiler symbol alias changed')
        return a

    check(canonical.keys() == fresh.keys(), 'compiler roles')
    for key, old in canonical.items():
        new = fresh[key]
        for k in ('symbol', 'section'):
            new[k] = label(old[k], new[k])
        for a, b in zip(old['fields'], new['fields'], strict=True):
            b[3] = label(a[3], b[3])
    check(fresh == canonical, 'fresh export bytes, numeric operands or object grouping changed')
    print('compiler', sha(path.read_bytes()), len(fresh), 'sections,',
          sum(a != b for a, b in names.items()), 'symbol or section renamings')
    return fresh


def verify_code(img, c, prediction):
    bindings, labels, placed, evidence = prediction
    row = c['guard']
    raw, target = bytes.fromhex(row['raw']), img.read('.text', GUARD, len(placed))
    flips = controls(placed, target)
    check(all(placed != img.read('.text', GUARD+i, len(placed)) for i in (-1, 1)), 'shifted guard')
    fields = check_prior(img, raw, placed, row, bindings, labels)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    ops = list(md.disasm(placed, GUARD))
    check(sum(op.size for op in ops) == len(placed), 'incomplete function decode')
    used, listing = set(), []
    for op in ops:
        p = None
        if op.disp_size == 4 and '[rip ' in op.op_str:
            p = op.address - GUARD + op.disp_offset
        elif op.bytes[0] in (0xe8, 0xe9) and op.imm_size == 4:
            if not GUARD <= op.operands[0].imm < GUARD + len(raw):
                p = op.address - GUARD + op.imm_offset
        note = ''
        if p is not None:
            check(rel32(placed, GUARD, p) == bindings[p], 'bad operand decode')
            rec = only(q for q in fields if q['offset'] == p)
            check((rec['kind'] == 4) == (op.bytes[0] in (0xe8, 0xe9)), 'instruction type')
            used.add(p)
            rec.update(instruction=hex(op.address), instruction_bytes=bytes(op.bytes).hex())
            note = f"  [+{p:#x} {labels[p]} {bindings[p]:#x} => {rec['resolved']}]"
        listing.append(f'{op.address:08x}  {bytes(op.bytes).hex():<28}  {op.mnemonic} {op.op_str}'
                       .rstrip() + note)
    check(used == set(bindings), 'unaccounted relocation')
    by_pc = {o.address - GUARD: o for o in ops}
    for pc in (0x139, 0x1bf):
        check([by_pc[pc+i].op_str for i in (0, 3, 6)] == ['rdi, r13', 'rdx, r14', 'rcx, r15']
              and by_pc[pc+9].mnemonic == 'call' and by_pc[pc+16].mnemonic == 'jne' and
              by_pc[pc+16].operands[0].imm == GUARD + 0x293, 'substring result dispatch')
    check(by_pc[0x37].op_str == 'eax, dword ptr [rbx + 0x50]' and
          by_pc[0x42].op_str == 'rbx, 0x18' and by_pc[0x162].operands[1].imm == 1,
          'home and second shard')
    for p, dest in bindings.items():
        for shift in (-1, 1):
            check(bind(row, GUARD, bindings | {p: dest + shift}) != target, 'missed field shift')
    alternatives = {}
    for name, values in evidence['alternatives'].items():
        positions = {p for p, role in labels.items() if role == name}
        dest = only({bindings[p] for p in positions})
        check(hex(dest) in values, 'omitted candidate')
        for other in set(values) - {hex(dest)}:
            changed = {p: int(other, 16) for p in positions}
            check(bind(row, GUARD, bindings | changed) != target, 'wrong-copy control')
        alternatives[name] = len(values) - 1
    vtable = bindings[90]
    helpers = [('guard', GUARD), ('pattern', bindings[323]),
               ('init', int(evidence['config']['initializer'], 16))]
    helpers += [(role, img.got[vtable + off]) for role, off in
                [('drop', 0), ('write_str', 24), ('write_char', 32), ('write_fmt', 40)]]
    frames = [unwind(img, role, start, c[role]) for role, start in helpers]
    diff = [i for i, (l, r) in enumerate(zip(raw, target, strict=True)) if l != r]
    mask = {p + j for p in bindings for j in range(4)}
    check(set(diff) <= mask and len(diff) == 125, 'unexpected different bytes')
    stats = dict(bytes=len(placed), instructions=len(ops), compiler_equal=len(raw)-len(diff),
                 outside_fields=len(raw)-len(mask), fields=len(bindings), placed_equal=len(placed),
                 fde_bytes=sum(f['fde_bytes'] for f in frames),
                 lsda_bytes=sum(f['lsda_bytes'] for f in frames),
                 prior_differences=7, current_differences=0, writable_cells=1)
    result = dict(target_sha256=SHA, start=GUARD, end=GUARD+len(placed), totals=stats,
                  compiler_sha256=sha((HERE/'compiler.json').read_bytes()),
                  prior_sha256=sha((HERE/'prior.json').read_bytes()),
                  review_sha256=sha((HERE/'review.json').read_bytes()),
                  witnesses_sha256=sha((HERE/'witnesses.json').read_bytes()),
                  source_sha256=sha(raw), placed_sha256=sha(placed), target_sha256_body=sha(target),
                  raw_differences=diff, fields=fields, unwind=frames, **evidence,
                  controls=dict(byte_mutations=flips, truncations=2, shifts=2,
                                displacement_shifts=2*len(fields), alternatives=alternatives))
    for f in fields:
        if f['offset'] in DIFFERENCES or f['offset'] == 51:
            print(f"+{f['offset']:#x} {f['role']} {f['placed']} -> {f['resolved']}",
                  f"{f['old']} -> {f['new']}")
    print('result', stats)
    print('controls', result['controls'])
    return result, ('\n'.join(listing) + '\n').encode()


def check_registry():
    rows = json.loads((HERE / 'witnesses.json').read_bytes())
    for path in sorted({t['registry'] for t in rows}):
        entries = json.loads(Path(path).read_bytes())['windows']
        for r in rows:
            if r['registry'] == path:
                w = only(k for k in entries if k['id'] == r['id'])
                check(w['target'] == 'node115' and all(w[key] == val for key, val in r.items()
                                                      if key != 'registry'), r['id'])
    print('registry', len(rows), 'disjoint helper extents and identities')


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('--compiler', type=Path, default=HERE / 'compiler.json')
    parser.add_argument('--registry', action='store_true')
    parser.add_argument('--write', action='store_true')
    options = parser.parse_args()
    print('RE-009 #3910 Linux #115', SHA, 'capstone', capstone.__version__)
    c = export(options.compiler)
    img = Image(Path('artifacts/node/115/hl-node'), True)
    original = img.data
    erase(img, 0)
    prediction = predict(img, c)
    erase(img, 0xcc)
    check(prediction == predict(img, c), 'prediction uses measured range')
    img.data = original
    evidence = prediction[-1]
    print('blanked guard, FDE and LSDA twice,', len(evidence['witnesses']), 'disjoint instructions,',
          len(evidence['helpers']), 'helper comparisons')
    result, listing = verify_code(img, c, prediction)
    if options.registry:
        check_registry()
    for name, data in [('comparison.json', (json.dumps(result, indent=2, sort_keys=True)+'\n').encode()),
                       ('placed.bin', prediction[2]), ('disassembly.txt', listing)]:
        if options.write:
            (HERE / name).write_bytes(data)
        check((HERE / name).read_bytes() == data, name + ' drift')
        print(sha(data), name)
    print('PASS 38 displacements, 37 immutable references, one static link to a writable cell')


if __name__ == '__main__':
    main()
