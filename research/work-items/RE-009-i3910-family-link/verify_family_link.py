"""RE-009 #3910. Static Linux #115 open and column-family cleanup comparison."""
import argparse
from bisect import bisect_right
from collections import defaultdict
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
WORK = Path('research/work-items')
sys.path.insert(0, str(WORK / 'RE-009-i3910-home-placement'))
from emit import FOLLOW, MEASURED
from replay import (Image, SHA, SOURCES, Witnesses, bind, check, check_fields,
                    compare_all, nearest, only, rel32, sha, source)
from byte_progress import compare, compare_data

# Only range identities are given. No operand, alias or previous binding is input.
ERASE = (0x3d53fc0, 0x3d5a400, 0x3d5bb40, 0x3d5ed10, 0x3d92f50, 0x3d95ba0)
OTHER_PROFILE = ('collect', 'insert', 'dying')
EXTERNAL = ('fold', 'collect', 'path', 'insert', 'dying')
IMPORTS = ('free', 'memcpy', 'memset', 'strlen')
NATIVE = {
    'init': '_GLOBAL__sub_I_db_impl.cc', 'string_init': 'basic_string',
    'db_impl': 'DBImpl4Open', 'default_cpp': 'DB4OpenERKNS_7Options',
    'cf_cpp': 'DB4OpenERKNS_9DBOptions', 'block_size': 'block_based_options_set_block_size',
    'create_missing': 'options_set_create_if_missing', 'write_buffer': 'options_set_write_buffer_size',
    'table_factory': 'options_set_block_based_table_factory', 'new_table': 'NewBlockBasedTableFactory',
    'cf_options': 'ColumnFamilyOptionsC2ERKNS_7Options', 'db_options': 'DBOptionsC2ERKNS_7Options',
    'cf_move': 'ColumnFamilyOptionsC1EOS0_', 'cf_copy': 'ColumnFamilyOptionsC2ERKS0_',
    'emplace': 'ColumnFamilyDescriptor', 'save_error': 'SaveError',
    'cpp_string': 'basic_string', 'string_construct': 'basic_string',
}


def erase(img, fill):
    sec = img.sections['.text']
    buf = bytearray(img.data)
    for a in ERASE:
        n = img.frames[a]['end'] - a
        p = sec['offset'] + a - sec['address']
        buf[p:p+n] = bytes([fill]) * n
    img.data = bytes(buf)


def material(record):
    spec = record['source']
    raw = source(spec['path'])
    if spec['encoding'] == 'hex':
        raw = bytes.fromhex(raw.decode())
    else:
        check(spec['encoding'] == 'binary', 'encoding')
    pos, size = spec['offset'], record['end'] - record['start']
    code = raw[pos:pos+size]
    check(len(code) == size and sha(code) == spec['body_sha256'], 'registered source')
    desc = record.get('relocations') or []
    fields = desc
    if isinstance(desc, dict):
        fields = json.loads(source(desc['path']))
        for key in desc['pointer']:
            fields = fields[key]
    return code, fields


def get_record(peer, registry):
    r = only(r for r in registry if r['id'] == peer['id'])
    while r['source'] != peer['source']:
        r = {**{k: v for k, v in r.items() if k != 'prior_candidate'}, **r['prior_candidate']}
    check(all(r.get(k) == v for k, v in peer.items() if k != 'registry') and
          r['target'] == 'node115', 'disjoint registry changed ' + peer['id'])


class Evidence(Witnesses):
    def __init__(self, img, compiler):
        super().__init__(img, {})
        self.s = compiler['sections']
        self.sizes = defaultdict(list)
        self.all_sizes = defaultdict(list)
        for a, f in img.frames.items():
            n = f['end'] - a
            self.all_sizes[n].append(a)
            if all(a >= img.frames[b]['end'] or f['end'] <= b for b in ERASE):
                self.sizes[n].append(a)
        self.alt = {}
        self.details = {}
        self.options = {}

    def matches(self, role):
        if role in self.alt:
            body, fields = self.alt[role]
        else:
            s = self.s[role]
            body, fields = bytes.fromhex(s['raw']), s['fields']
        mask = check_fields(body, fields)
        segments = []
        prev = 0
        for off, *_ in sorted(fields):
            segments.append((prev, body[prev:off]))
            prev = off + 4
        segments.append((prev, body[prev:]))
        segments.sort(key=lambda r: -len(r[1]))
        hits = []
        for a in self.sizes[len(body)]:
            code = self.text(a)
            if all(code[i:i+len(b)] == b for i, b in segments):
                hits.append(a)
        check(hits, 'missing disjoint template ' + role)
        self.comparisons[role] = dict(size=len(body), sha256=sha(body),
                                      differing_profile=role in self.alt,
                                      probe_size=len(self.s[role]['raw']) // 2,
                                      unmasked_bytes=len(body)-len(mask),
                                      candidates=list(map(hex, sorted(hits))))
        self.options[role] = hits
        return hits

    def checked_peers(self):
        peers = json.loads((HERE / 'peers.json').read_bytes())
        verified = {}
        for role, row in peers.items():
            a = row['start']
            target = self.text(a)
            check(a + len(target) == row['end'] and sha(target) == row['target_body_sha256'],
                  'registered extent ' + role)
            raw, fields = material(row)
            result = compare(raw, target, fields)
            check(result['relocation_qualified'], 'peer ' + role)
            if role in OTHER_PROFILE:
                self.alt[role] = (raw, [(f['offset'], f['kind'], f['addend']) for f in fields])
            elif role in ('fold', 'path'):
                check('Iterator' in row['label'] or 'iterator' in row['label'] or
                      'RocksDB path' in row['label'], 'disjoint peer')
            elif role in NATIVE:
                check(NATIVE[role] in row['label'], 'native label ' + role)
            elif role in ('io_debug', 'grow'):
                token = 'Debug3fmt' if role == 'io_debug' else '8grow_one17h'
                check(token in row['label'], 'peer label')
            else:
                check(row['label'].endswith(role), 'exported name ' + role)
            verified[role] = dict(start=hex(a), size=len(target), fields=len(fields),
                                  raw_equal=result['raw_equal_bytes'])
        self.details['peers'] = verified
        return {k: v['start'] for k, v in peers.items()}

    def growth(self, aliases, family_slot):
        """Find the one grow_one slot without a remaining FF/2 or FF/4 RIP call."""
        sec = self.img.sections['.text']
        a = sec['address']
        text = self.img.read('.text', a, sec['size'])
        starts = sorted(self.img.frames)
        used = {}
        for opcode in (b'\xff\x15', b'\xff\x25'):
            p = text.find(opcode)
            while 0 <= p <= len(text) - 6:
                slot = rel32(text, a, p + 2)
                if slot in aliases and slot not in used:
                    field = a + p + 2
                    parent = starts[bisect_right(starts, field) - 1]
                    check(self.edge(parent, field - parent) == slot, 'growth call boundary')
                    used[slot] = field
                p = text.find(opcode, p + 1)
        unused = only(set(aliases) - used.keys())
        check(len(aliases) == 15 and unused + 8 == family_slot, 'growth slot order')
        self.details['growth_witnesses'] = {hex(k): hex(v) for k, v in used.items()}
        self.options['grow'] = aliases
        return unused

    def slots(self, peers):
        slots = {k: only(self.dyn[a]) for k, a in peers.items()
                 if k not in (*EXTERNAL, *NATIVE, 'grow')}
        slots['grow'] = self.growth(self.dyn[peers['grow']], slots['rocksdb_open_column_families'])
        check(self.text(peers['grow'])[38:50] == bytes.fromhex('41b80800000041b940000000'),
              'growth alignment 8 and stride 64')
        for name in IMPORTS:
            slots[name] = only(p for p, info, addend in self.img.relas('.rela.dyn')
                               if info & 0xffffffff == 6 and addend == 0 and
                               self.img.symbol(info >> 32, True)[0] == name)
        plt = self.img.sections['.plt']
        stubs = []
        for p in range(plt['address'], plt['address'] + plt['size'], 16):
            code = self.img.read('.plt', p, 6)
            if code[:2] == b'\xff\x25' and self.img.imports.get(rel32(code, p, 2)) == '_Unwind_Resume':
                stubs.append(p)
        slots['_Unwind_Resume'] = only(stubs)
        return slots

    def compatible(self, role):
        """Use unwind bytes only, including LSDA. Keep all equally shaped entries."""
        r = self.s[role]
        tab, frame = bytes.fromhex(r['lsda']), bytes.fromhex(r['fde'])
        start = 21 if tab else 17
        candidates = []
        sizes = self.all_sizes[len(bytes.fromhex(r['raw']))]
        for a in sizes:
            info = self.img.frames[a]
            if bool(info['lsda']) != bool(tab):
                continue
            if tab and self.img.read('.gcc_except_table', info['lsda'], len(tab)) != tab:
                continue
            actual = record(self.img, info['fde'])
            if actual[start:].rstrip(b'\0') == frame[start:].rstrip(b'\0'):
                candidates.append(a)
        check(candidates, 'unwind shape ' + role)
        self.details.setdefault('unwind_candidates', {})[role] = dict(
            size_matches=len(sizes), compatible=list(map(hex, sorted(candidates))))
        self.options[role] = candidates
        return candidates


def record(img, address):
    n, = struct.unpack('<I', img.read('.eh_frame', address, 4))
    return img.read('.eh_frame', address, 4 + n)


def helpers(w, peers, slots):
    edge, text = w.edge, w.text
    addresses = dict(open=only(w.compatible('open')), descriptor=only(w.compatible('descriptor')))
    root = addresses['open']
    check(edge(0x4524660, 547) == root and text(0x4524660)[543:547] == bytes.fromhex('4531c0e8'),
          'empty descriptor caller')
    for name in ('fold', 'collect', 'path', 'insert', 'names', 'handles'):
        addresses[name] = only(w.matches(name))
        if name in EXTERNAL:
            check(addresses[name] == peers[name], 'disjoint compiler match')
    for name in ('error', 'strings', 'dying', 'options', 'lifetime_vec'):
        addresses[name] = nearest(w.matches(name), root)
    for name, anchor in [('block', root), ('local_vec', root), ('descriptors', addresses['options']),
                         ('release', addresses['options'])]:
        addresses[name] = nearest(w.compatible(name), anchor)
    check({addresses[k] for k in MEASURED} == set(ERASE), 'assigned held-out ranges')
    opts = addresses['options']
    collect = addresses['collect']
    check(edge(collect, 586) == edge(collect, 621) == opts, 'collector cleanup')
    vec = addresses['lifetime_vec']
    check(edge(vec, 46) == edge(vec, 126) == opts and
          edge(collect, 596) == nearest(w.options['lifetime_vec'], opts) != vec,
          'local and exported option vectors')
    check(addresses['error'] == edge(0x3d580e0, 49) == edge(0x3d580a0, 30), 'io cleanup')
    check(edge(addresses['names'], 202) == nearest(w.matches('external_strings'), opts)
          != addresses['strings'], 'distinct CString vectors')
    check(edge(addresses['handles'], 404) in w.matches('pairs') and
          edge(0x2a0e110, 998) == edge(0x2a0db40, 1035) == addresses['handles'], 'handle builder')
    dy = addresses['dying']
    check(edge(0x3d5b5c0, 167) == edge(0x3d62850, 295) == peers['dying'] == dy, 'btree iterator')
    addresses['map_drop'] = only(a for a in w.matches('map_drop') if edge(a, 98) == dy == edge(a, 135))
    slots['env'] = edge(opts, 28)
    slots['cache'] = edge(opts, 53)
    check(slots['cache'] == edge(opts, 94) == edge(opts, 135) == edge(0x4524660, 389),
          'cache destructor aliases')
    for role in ('cache', 'env'):
        check(edge(w.img.got[slots[role]], 10) == slots['rocksdb_' + role + '_destroy'], role)
    return addresses


def native(w, peer, addresses, slots):
    """Corroborate the option fields and both openings, entirely outside the six."""
    img, edge, text = w.img, w.edge, w.text
    caller = 0x4524660
    for p, name in [(409, 'block_size'), (415, 'rocksdb_options_create'), (458, 'create_missing'),
                    (472, 'write_buffer'), (485, 'table_factory')]:
        check(img.got[edge(caller, p)] == peer[name], 'EVM option ' + name)
    values = {}
    for offset, name, expected, setter in (
            (402, 'block_size', 16384, '48897758c3'),
            (451, 'create_missing', 1, '4084f60f9507c3'),
            (462, 'write_buffer', 134217728, '4889b7a8040000c3')):
        opcode, value = struct.unpack_from('<BI', text(caller), offset)
        check(opcode == 0xbe and value == expected and text(peer[name])[4:] == bytes.fromhex(setter),
              'option value and store field')
        values[name] = value
    check(edge(peer['table_factory'], 22) == peer['new_table'], 'table factory')
    check(text(caller)[523:546] == bytes.fromhex('498b542418498b4c2420488d7c2468488d7424284531c0'),
          'EVM root pair and options')
    fold, collect = addresses['fold'], addresses['collect']
    check(edge(fold, 42) == slots['rocksdb_options_create'] and
          edge(fold, 310) == slots['rocksdb_options_destroy'], 'descriptor lifetime')
    check(text(fold)[184:220] == bytes.fromhex(
        '48c1e1064989440d20410f114c0d10410f11440d0049895c0d284d89640d3049895c0d38'),
          '64-byte descriptor and 40-byte options')
    check(text(collect)[45:49] == bytes.fromhex('48c1ed06') and
          text(collect)[112:116] == bytes.fromhex('49c1e705'), '64-byte input and 32-byte lifetime')
    # The two C wrappers use separate C++ overloads, which converge one level down.
    plain, family = peer['rocksdb_open'], peer['rocksdb_open_column_families']
    default, multi = peer['default_cpp'], peer['cf_cpp']
    for va, calls in [
        (plain, {50: 'cpp_string', 69: 'default_cpp', 87: 'save_error'}),
        (family, {151: 'cf_options', 168: 'cpp_string', 238: 'cf_copy', 251: 'emplace',
                  347: 'cpp_string', 368: 'db_options', 400: 'cf_cpp', 424: 'save_error'}),
        (peer['emplace'], {80: 'cf_move'}),
        (default, {73: 'db_options', 84: 'cf_options', 161: 'string_construct', 180: 'cf_copy',
                   3206: 'cf_cpp'}),
        (multi, {33: 'db_impl'}),
        (peer['init'], {1650: 'string_init'}),
    ]:
        for p, role in calls.items():
            check(edge(va, p) == peer[role], 'native edge ' + role)
    check(text(family)[258:266] == bytes.fromhex('4883c3084983c408') and
          text(family)[526:530] == bytes.fromhex('488904d9') and
          text(peer['emplace'])[84:92] == bytes.fromhex('4881430820030000'),
          'eight-byte names, options and handles, 800-byte C++ descriptor')
    init = img.sections['.init_array']
    init_slot = only(p for p, t in img.got.items() if t == peer['init'] and
                     init['address'] <= p < init['address'] + init['size'])
    name = edge(peer['init'], 1642)
    obj = edge(peer['init'], 1635)
    check(obj == edge(default, 91) and img.read('.rodata', name, 8) == b'default\0' and
          text(peer['init'])[1646:1649] == bytes.fromhex('4889ef'), 'default family constructor')
    check(text(multi)[28:32] == bytes.fromhex('6a016a00'), 'DBImpl::Open flags')
    w.details['native'] = dict(evm_options=values, descriptor_size=64, lifetime_size=32,
                               native_descriptor_size=800, init_slot=hex(init_slot),
                               default_object=hex(obj), name=hex(name))


def literals(w, data, roles, slots):
    raw = {k: bytes.fromhex(v['raw']) for k, v in data.items()}
    result = {k: w.literal(raw[k]) for k in ('directory', 'null_handle', 'panic_text')}
    first = data['null_handle']
    second = data['null_db']
    check(first['alignment'] == second['alignment'] == 1 and
          first['section'].endswith('.6') and first['section'][:-1] + '7' == second['section'],
          'adjacent compiler constants')
    result['null_db'] = result['null_handle'] + len(raw['null_handle'])
    ro = w.img.sections['.rodata']
    corpus = w.img.read('.rodata', ro['address'], ro['size'])
    needle = raw['null_db']
    hits, pos = [], corpus.find(needle)
    while pos >= 0:
        hits.append(ro['address'] + pos)
        pos = corpus.find(needle, pos + 1)
    check(len(hits) == 3 and result['null_db'] in hits, 'null database literal pool')
    w.options['null_db'] = hits
    loc = data['location']
    check(loc['file_suffix'].endswith('/src/db_options.rs'), 'compiler Location')
    result['location'] = only(w.location(b'/rocksdb/src/db_options.rs', loc['line'], loc['column']))
    actual = w.img.read('.data.rel.ro', result['location'], 24)
    check(actual[:8] == raw['location'][:8] and actual[16:] == raw['location'][16:],
          'source location coordinates')
    fold = roles['fold']
    panic = only(v for k, v in slots.items() if 'begin_panic' in k)
    check(w.edge(fold, 249) == result['panic_text'] and w.edge(fold, 256) == result['location'] and
          w.edge(fold, 267) == panic, 'shared option panic')
    w.details['location'] = dict(compiled_size=struct.unpack_from('<Q', raw['location'], 8)[0],
                                 target_size=struct.unpack_from('<Q', actual, 8)[0],
                                 file_address=hex(w.img.got[result['location']]))
    return result


def fallback_checks(w, selected):
    """Keep the three different helper bodies in view. Check their ABI constraints."""
    def layout(raw):
        return [(op.address, op.mnemonic, op.op_str) for op in w.md.disasm(raw, 0)]

    def has(ops, mnemonic, text):
        return any(name == mnemonic and text in operand for _, name, operand in ops)

    for name in OTHER_PROFILE:
        item = w.s[name]
        raw = bytes.fromhex(item['raw'])
        target = w.text(selected[name])
        mask = check_fields(raw, item['fields'])
        # Exhaustive comparison of the other monomorphization against disjoint FDEs.
        candidates = []
        for addr in w.sizes[len(raw)]:
            code = w.text(addr)
            if all(i in mask or code[i] == raw[i] for i in range(len(raw))):
                candidates.append(addr)
        check(selected[name] not in candidates, 'expected different context ' + name)
        w.comparisons[name].update(probe_candidates=list(map(hex, sorted(candidates))))
        if len(raw) == len(target):
            nonfields = [i for i in range(len(raw)) if raw[i] != target[i] and i not in mask]
            check(nonfields, 'missing negative')
            w.comparisons[name].update(probe_nonfield_misses=nonfields)
        w.options[name] = sorted(set(w.options[name]) | set(candidates))
        for data in (target, raw):
            ops = layout(data)
            if name == 'collect':
                check(has(ops, 'shr', ', 6') and has(ops, 'shl', ', 5'), '64 to 32 stride')
            elif name == 'insert':
                check(has(ops, 'movzx', '+ 0x16a]') and has(ops, 'add', '-0x18') and
                      has(ops, 'mov', '*8 + 0x110]') and has(ops, 'mov', '*8 + 0x170]'),
                      'String key and pointer value')
            else:
                check(has(ops, 'movzx', '+ 0x16a]'), 'matching BTree node length slot')
    wrong = only(int(a, 16) for a in w.comparisons['collect']['probe_candidates'])
    check(w.edge(wrong, 590) == w.edge(wrong, 625) != selected['options'],
          'other collector uses different option drop')
    check(has(layout(w.text(selected['handles'])), 'mov', '+ 0x16a]'),
          'handle map node length slot')


def predict(img, compiler):
    w = Evidence(img, compiler)
    peers = w.checked_peers()
    slots = w.slots(peers)
    m = helpers(w, peers, slots)
    fallback_checks(w, m)
    native(w, peers, m, slots)
    data = compiler['literals']
    locs = literals(w, data, m, slots)
    # Bind compiler symbols, including local and exported copies, only once.
    def symbol(role, offset):
        return only(n for p, _, _, n in w.s[role]['fields'] if p == offset)

    rename = {symbol('open', i): role for i, (role, _) in FOLLOW.items()}
    rename.update({v['symbol']: k for k, v in data.items()})
    rename.update({symbol('descriptor', 174): 'block', symbol('options', 28): 'env',
                   symbol('options', 53): 'cache', symbol('open', 1206): 'grow',
                   symbol('open', 519): 'io_debug'})
    check('8grow_one17h' in symbol('open', 1206) and 'Debug3fmt' in symbol('open', 519),
          'growth and Debug symbol')
    choices = m | slots | locs
    renamed, placed = {}, {}
    for role in MEASURED:
        t = w.s[role]
        fields = [[p, k, add, rename.get(n, n)] for p, k, add, n in t['fields']]
        renamed[role] = fields
        placed[role] = bind(bytes.fromhex(t['raw']), m[role], fields, choices)
    evidence = dict(**w.details, templates=w.comparisons, witnesses=w.reads,
                    candidates={name: sorted(map(hex, vals)) for name, vals in w.options.items()},
                    choices={k: hex(v) for k, v in choices.items()})
    return m, renamed, choices, placed, evidence


def metadata(img, address, item):
    f = img.frames[address]
    cie, fde, lsda = f['cie'], f['fde'], f['lsda']
    c, d, tab = [bytearray.fromhex(item[k]) for k in ('cie', 'fde', 'lsda')]
    check(d[8:12] == bytes(4) and bool(tab) == bool(lsda), 'unwind form')
    struct.pack_into('<Ii', d, 4, fde + 4 - cie, address - fde - 8)
    result = dict(cie=hex(cie), fde=hex(fde), cie_bytes=len(c), fde_bytes=len(d), lsda_bytes=len(tab))
    if tab:
        personality = only(k for k, v in img.got.items() if v == 0x5cad7b0)
        check(c[19:23] == d[17:21] == bytes(4), 'unwind placeholders')
        struct.pack_into('<i', c, 19, personality - cie - 19)
        struct.pack_into('<i', d, 17, lsda - fde - 17)
        compare_all(tab, img.read('.gcc_except_table', lsda, len(tab)))
        check(img.read('.gcc_except_table', lsda + 1, len(tab)) != tab, 'shifted exception table')
        result.update(lsda=hex(lsda), personality_slot=hex(personality), lsda_sha256=sha(tab))
    compare_all(c, record(img, cie))
    compare_all(d, record(img, fde))
    result.update(cie_sha256=sha(c), fde_sha256=sha(d), placed_fde=d.hex())
    return result


def operands(code, base, fields):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    ops = list(md.disasm(code, base))
    check(sum(op.size for op in ops) == len(code), 'incomplete decode')
    rip, direct = {}, {}
    for op in ops:
        if op.disp_size == 4 and '[rip ' in op.op_str:
            rip[op.address - base + op.disp_offset] = op
        elif op.bytes[0] in (0xe8, 0xe9) and op.imm_size == 4:
            dest = op.operands[0].imm
            if not base <= dest < base + len(code):
                direct[op.address - base + op.imm_offset] = op
    check({p for p, k, *_ in fields if k == 4} == set(direct), 'external call/jump fields')
    check({p for p, k, *_ in fields if k != 4} == set(rip), 'RIP fields')
    return ops, direct | rip


def baseline(va, raw, fields):
    """Read earlier scores only after all six predictions are fixed."""
    original = WORK / 'RE-009-node115-open-family-cleanup'
    old = only(t for t in json.loads(source(original / 'records.json'))['records'] if t['start'] == va)
    pos = old['source_offset']
    obj = bytes.fromhex(source(original / 'rebuilt.hex').decode())
    check(obj[pos:pos+len(raw)] == raw and old['source_body_sha256'] == sha(raw),
          'original compiler section')
    check([(r['offset'], r['kind'], r['addend']) for r in old['relocations']] ==
          [(o, k, a) for o, k, a, _ in fields], 'compiler operands')
    if va == 0x3d53fc0:
        return raw, old['relocations']
    wave = WORK / 'RE-009-i3910-storage-relocations-wave4'
    t = only(t for t in json.loads(source(wave / 'comparison.json'))['records'] if t['start'] == va)
    pos = t['source_offset']
    code = source(wave / 'placed.bin')[pos:pos+len(raw)]
    check(sha(raw) == t['prior_source_body_sha256'] and sha(code) == t['source_body_sha256'] and
          len(t['relocations']) == t['relocations_remaining'], 'wave 4 baseline')
    return code, t['relocations']


def compare_code(img, compiler, prediction):
    roles, refs, bindings, placed, evidence = prediction
    out, rows, disassembly = bytearray(), [], []
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for role in sorted(MEASURED, key=roles.get):
        a, code, fields = roles[role], placed[role], refs[role]
        item = compiler['sections'][role]
        raw = bytes.fromhex(item['raw'])
        target = img.read('.text', a, img.frames[a]['end'] - a)
        flips = compare_all(code, target)
        check(code != img.read('.text', a+1, len(code)) and
              code != img.read('.text', a-1, len(code)), 'shifted window')
        mask = check_fields(raw, fields)
        ops, decoded = operands(code, a, fields)
        prior, remain = baseline(a, raw, fields)
        diff = [i for i in range(len(code)) if raw[i] != target[i]]
        before = [i for i in range(len(code)) if prior[i] != target[i]]
        check(set(diff) <= mask and compare(prior, target, remain)['relocation_qualified'],
              'non-relocation mismatch')
        frame = metadata(img, a, item)
        inst = {}
        for p, k, add, name in fields:
            op = decoded[p]
            check(rel32(code, a, p) == bindings[name] + add + 4, 'operand decode')
            changed = bytearray(code)
            struct.pack_into('<i', changed, p, bindings[name] + add + 1 - a - p)
            check(changed != target, 'missed field shift')
            inst[op.address] = f'  [{p} {name} {bindings[name]:#x} addend {add}]'
        alternates = {}
        for name in {n for *_, n in fields} & evidence['candidates'].keys():
            possible = {int(v, 16) for v in evidence['candidates'][name]}
            check(bindings[name] in possible, 'omitted candidate')
            for alt in possible - {bindings[name]}:
                check(bind(raw, a, fields, bindings | {name: alt}) != target, 'alternative binding')
            alternates[name] = len(possible) - 1
        # Compare native path arguments and the descriptor name built by the Rust code.
        if role == 'open':
            by_pos = {op.address-a: op for op in ops}
            check(by_pos[56].op_str == 'r8, r8' and by_pos[59].operands[0].imm == a + 88 and
                  by_pos[930].operands[0].imm == a + 1432, 'empty input dispatch')
            check(by_pos[1432].op_str == by_pos[2318].op_str == 'rdi, qword ptr [r12 + 0x20]',
                  'native options operand')
            string = bytearray(7)
            for pos in (1076, 1083):
                op = by_pos[pos]
                struct.pack_into('<I', string, op.operands[0].mem.disp, op.operands[1].imm)
            check(string == b'default', 'overlapping stores to default family name')
        disassembly.append(f'{role}  {a:#x}..{a+len(code):#x}')
        disassembly += [f'{op.address:08x}  {bytes(op.bytes).hex():<28}  {op.mnemonic} {op.op_str}'
                        .rstrip() + inst.get(op.address, '') for op in ops]
        disassembly.append('')
        row = dict(start=a, end=a+len(code), role=role, symbol=item['symbol'], size=len(code),
                   source_offset=len(out), raw_body_sha256=sha(raw), prior_body_sha256=sha(prior),
                   source_body_sha256=sha(code), target_body_sha256=sha(target),
                   raw_equal=len(raw)-len(diff), raw_differences=diff, unmasked_bytes=len(raw)-len(mask),
                   prior_equal=len(code)-len(before), prior_differences=before,
                   prior_masks=[r['offset'] for r in remain], prior_masked=len(remain),
                   placed_equal=len(code), relocations=[], fields=len(fields), bindings=fields,
                   instructions=len(ops), unwind=frame, controls=dict(
                       bit_flips=flips, shifts=2, truncations=2, field_shifts=len(fields),
                       alternate_bindings=alternates))
        rows.append(row)
        out.extend(code)
        print(f"{a:#x}..{a+len(code):#x} {role} raw {row['raw_equal']} prior {row['prior_equal']} "
              f"placed {len(code)}/{len(code)} RELAs {len(fields)} masks {len(remain)} -> 0 "
              f"FDE {frame['fde_bytes']} LSDA {frame['lsda_bytes']}")
    # Disjoint native evidence includes incoming flags, default literal construction
    # and C++ overload convergence. No text here contributes to the measured score.
    for k, segments in {
        'evm': [(387, 551)], 'fold': [(0, 63), (151, 231), (242, 272)],
        'collect': [(14, 130)], 'rocksdb_open': [(0, 92)],
        'rocksdb_open_column_families': [(0, 272), (290, 430), (496, 555)],
        'init': [(1632, 1675)], 'default_cpp': [(72, 184), (3161, 3210)],
        'cf_cpp': [(0, 39)], 'emplace': [(0, 94)],
    }.items():
        a = 0x4524660 if k == 'evm' else int(evidence['peers'][k]['start'], 16)
        batch = img.read('.text', a, img.frames[a]['end'] - a)
        disassembly.append(f'{k}  {a:#x}  selected disjoint instruction spans')
        for pc, n, mnemonic, operands_ in md.disasm_lite(batch, a):
            if any(low <= pc - a < high for low, high in segments):
                disassembly.append(f'{pc:08x}  {batch[pc-a:pc-a+n].hex():<28}  {mnemonic} {operands_}'.rstrip())
        disassembly.append('')
    totals = {k: sum(r[k] for r in rows) for k in
              ('raw_equal', 'unmasked_bytes', 'prior_equal', 'placed_equal', 'size',
               'fields', 'prior_masked', 'instructions')}
    totals.update(alternatives=sum(sum(r['controls']['alternate_bindings'].values()) for r in rows),
                  fde_bytes=sum(r['unwind']['fde_bytes'] for r in rows),
                  lsda_bytes=sum(r['unwind']['lsda_bytes'] for r in rows),
                  distinct_cie_bytes=sum({r['unwind']['cie']: r['unwind']['cie_bytes']
                                          for r in rows}.values()))
    check([totals[k] for k in ('raw_equal', 'prior_equal', 'size', 'fields', 'prior_masked',
                               'fde_bytes', 'lsda_bytes')] == [5768, 6189, 6370, 156, 50, 400, 424],
          'totals changed')
    print('totals', totals)
    return dict(records=rows, totals=totals, placed_sha256=sha(out)), bytes(out), '\n'.join(disassembly)



def compare_data_records(img, compiler, evidence, result):
    """Additional file-backed records only. Reused general CIEs and peers earn no new rows."""
    records, data = [], bytearray()
    dynamic = {addr: (info & 0xffffffff, add) for addr, info, add in img.relas('.rela.dyn')}

    def add(role, address, section, body, relas=None):
        target = img.read(section, address, len(body))
        flips = compare_all(body, target)
        comparison = compare_data(body, target, relas or [], dynamic, address)
        check(comparison['raw_equal'] and comparison['relocation_qualified'], 'file object')
        check(img.read(section, address + 1, len(body)) != body, 'shifted file object')
        records.append(dict(role=role, address=address, size=len(body), section=section,
                            source_offset=len(data), source_body_sha256=sha(body),
                            target_body_sha256=sha(target), relocations=relas or [], bit_flips=flips,
                            comparison=comparison))
        data.extend(body)

    for row in result['records']:
        role, frame = row['role'], row['unwind']
        if role in ('open', 'descriptor'):
            add(role + '_fde', int(frame['fde'], 16), '.eh_frame', bytes.fromhex(frame['placed_fde']))
            add(role + '_lsda', int(frame['lsda'], 16), '.gcc_except_table',
                bytes.fromhex(compiler['sections'][role]['lsda']))
    for role in ('directory', 'panic_text', 'null_handle', 'null_db'):
        add(role, int(evidence['choices'][role], 16), '.rodata',
            bytes.fromhex(compiler['literals'][role]['raw']))
    # Keep the unmapped compiler Location as a negative comparison.
    mapped = json.loads((HERE / 'location.json').read_bytes())
    root = b'/home/ubuntu/hl/code_Mainnet/z_vendor/rocksdb/src/'
    for a, f in [(0x430b0d, b'db.rs'), (0x44d8a0, b'db_iterator.rs')]:
        check(img.read('.rodata', a, len(root+f)) == root+f, 'vendor directory')
    filename = bytes.fromhex(mapped['filename'])
    loc = bytes.fromhex(mapped['raw'])
    plain = bytes.fromhex(compiler['literals']['location']['raw'])
    check(filename == root + b'db_options.rs' and
          loc == struct.pack('<QQII', 0, len(filename), 3065, 13), 'compiler path remap')
    check([i for i in range(len(plain)) if plain[i] != loc[i]] == [8], 'non-path bytes changed')
    ro = img.sections['.rodata']
    corpus = img.read('.rodata', ro['address'], ro['size'])
    check(corpus.count(filename) == 1, 'unique db_options source')
    path = ro['address'] + corpus.index(filename)
    add('options_filename', path, '.rodata', filename)
    va = int(evidence['choices']['location'], 16)
    rel = dict(offset=0, width=8, kind=8, addend=path)
    add('options_location', va, '.data.rel.ro', loc, [rel])
    check(img.got[va] == path, 'location RELATIVE pointer')
    try:
        compare_data(loc, loc, [rel | {'addend': path + 1}], dynamic, va)
    except ValueError as error:
        check('Data relocation differs' in str(error), 'unexpected negative')
    else:
        raise ValueError('shifted Location addend accepted')
    check(len(data) == 731 and len(records) == 10, 'file-backed extents')
    print('supplementary data', len(records), 'records', len(data),
          'bytes, 1 verified RELATIVE slot, remap and shifted addend control')
    result.update(data_records=records, data_sha256=sha(data),
                  location_sha256=sha((HERE / 'location.json').read_bytes()))
    return bytes(data)


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('--compiler', type=Path, default=HERE / 'compiler.json')
    parser.add_argument('--registry', action='store_true')
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    print('RE-009 #3910 Linux #115 SHA-256', SHA)
    compiler = json.loads(args.compiler.read_bytes())
    print('compiler', sha(args.compiler.read_bytes()), 'capstone', capstone.__version__)
    img = Image(Path('artifacts/node/115/hl-node'), target=True)
    original = img.data
    erase(img, 0)
    prediction = predict(img, compiler)
    erase(img, 0xcc)
    check(prediction == predict(img, compiler), 'prediction depends on erased code')
    print('two simultaneous six-range erasures agree, disjoint fields', len(prediction[-1]['witnesses']))
    img.data = original
    result, code, listing = compare_code(img, compiler, prediction)
    data_bytes = compare_data_records(img, compiler, prediction[-1], result)
    if args.registry:
        peers = json.loads((HERE / 'peers.json').read_text())
        for path in sorted({v['registry'] for v in peers.values()}):
            registry = json.loads(Path(path).read_bytes())['windows']
            for row in peers.values():
                if row['registry'] == path:
                    get_record(row, registry)
        print('registry matches', len(peers), 'disjoint peers')
    summary = dict(target_sha256=SHA, compiler_sha256=sha(args.compiler.read_bytes()),
                   peers_sha256=sha((HERE / 'peers.json').read_bytes()),
                   inputs=SOURCES, **prediction[-1], **result)
    for path, data in {'placed.bin': code, 'data.bin': data_bytes, 'disassembly.txt': listing.encode(),
                       'comparison.json': (json.dumps(summary, indent=2, sort_keys=True) + '\n').encode()}.items():
        if args.write:
            (HERE / path).write_bytes(data)
        check((HERE / path).read_bytes() == data, 'packet drift ' + path)
        print(sha(data), path)
    print('PASS code and unwind comparisons, disjoint native edges, field and byte controls')


if __name__ == '__main__':
    main()
