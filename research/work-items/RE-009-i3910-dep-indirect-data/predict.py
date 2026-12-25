"""Predict five data objects, withholding both 120-byte trait pairs and both string vectors."""
from copy import copy
from pathlib import Path
import json
import struct

import capstone as cs
from capture import digest, read, relas, require, target, uc
import byte_progress as bp

HERE = Path(__file__).resolve().parent
ITEMS = Path('research/work-items')
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True

# Censorship coordinates only. The predictor derives addresses from the consumers.
SECRET = [
    ('.data.rel.ro', 0x63f99a0, 120),
    ('.data.rel.ro', 0x63f9f40, 120),
    ('.data.rel.ro', 0x6445a70, 24),
    ('.data.rel.ro', 0x6464fd8, 24),
    ('.rodata', 0x941d03, 92),
]


def blind(image, poison):
    view = copy(image)
    buf = bytearray(image.data)
    dyn = relas(image)
    for section, start, size in SECRET:
        at = image._offset(section, start)
        buf[at:at + size] = bytes([poison]) * size
        for slot in range(start, start + size):
            if slot in dyn:
                pos, _, _ = dyn.pop(slot)
                buf[pos:pos + 24] = bytes([poison]) * 24
    view.data = bytes(buf)
    view.slots = {a: name for a, name in image.slots.items() if a in dyn}
    view._frames = {}
    return view, {a: addend for a, (_, info, addend) in dyn.items() if info == 8}


def pc(image, function, off):
    length = image.fdes[function]['end'] - function
    code = image.body(function, length)
    ins, = [x for x in MD.disasm(code, function)
            if x.address + x.size == function + off + 4]
    require((ins.mnemonic == 'lea' and ins.disp_size == 4 and '[rip' in ins.op_str)
            or (ins.mnemonic in ('call', 'jmp') and ins.imm_size == 4), 'operand form')
    return target(code, function, off)


def rows(item):
    return [dict(offset=int(key), width=4, kind=v['kind'], addend=v['addend'])
            for key, v in sorted(item['fields'].items(), key=lambda pair: int(pair[0]))]


def code_evidence(image, va, source, fields):
    require(image.fdes[va]['end'] == va + len(source), 'FDE boundary')
    actual = image.body(va, len(source))
    comp = bp.compare(source, actual, fields)
    require(comp['relocation_qualified'], 'non-field method mismatch')
    return dict(address=va, source_sha256=digest(source), target_sha256=digest(actual), comparison=comp)


def candidates(image, item):
    raw = bytes.fromhex(item['object'])
    mask = [(r['offset'], r['width']) for r in rows(item)]
    return sorted(a for a, f in image.fdes.items() if f['end'] - a == len(raw)
                  and uc.same_code(raw, mask, image.body(a, len(raw))))


def boxed_peers(image, pointers, parent, obj):
    # Walk consecutively linked Display + Error pairs until either the
    # supertrait relationship or the monomorphic Display shape stops.
    raw = bytes.fromhex(obj['tables']['boxed']['object'])
    matches = candidates(image, obj['code']['boxed_display'])
    peers = []
    for step in [-120, 120]:
        pos = parent + step
        while pointers.get(pos + 40) == pos - 32 and pointers.get(pos + 32) in matches:
            require(pointers[pos - 8] == pointers[pos + 32] and pointers[pos] == pointers[pos - 32],
                    'peer method disagreement')
            data = read(image, '.data.rel.ro', pos - 32, 32)
            require(read(image, '.data.rel.ro', pos, 24) == data[:24], 'peer header')
            peers.append(dict(parent=pos, size=struct.unpack_from('<Q', data, 8)[0],
                              display=pointers[pos + 32], drop=pointers[pos], same_layout=data == raw))
            pos += step
    same = [x for x in peers if x['same_layout']]
    require(len(peers) == 14 and len(same) == 2, 'sibling layout count')
    display, = {x['display'] for x in peers}
    drops = {x['drop'] for x in same}
    require(len(drops) == 1, 'typed destructor disagreement')
    drop, = drops
    return display, drop, peers


def traits(image, pointers, obj):
    code = obj['code']
    methods = {}
    anchor = 0x14cbe80

    def bind(role, address):
        entry = code[role]
        result = code_evidence(image, address, bytes.fromhex(entry['object']), rows(entry))
        methods[role] = dict(**result, symbol=entry['symbol'])

    bind('constructor', anchor)
    table = pc(image, anchor, 8)
    require(read(image, '.data.rel.ro', table, 48) == bytes(48) and
            all(table + i in pointers for i in range(0, 48, 8)), 'constructor table')
    parents = {}
    for role, index, off in [('borrow', 8, 7), ('boxed', 16, 6)]:
        accessor = pointers[table + index]
        bind(role, accessor)
        parents[role] = pc(image, accessor, off)
    fmt, drop, peers = boxed_peers(image, pointers, parents['boxed'], obj)
    bind('boxed_display', fmt)
    bind('drop', drop)
    lazy = pc(image, anchor, 134)
    require(pc(image, drop, 11) == lazy and
            code['constructor']['fields']['134']['symbol'] == code['drop']['fields']['11']['symbol']
            == code['lazy']['symbol'], 'shared LazyLock drop')
    bind('lazy', lazy)
    require(len(bytes.fromhex(obj['default_allocator_lazy_lock']['object'])) == 554 and
            len(bytes.fromhex(code['lazy']['object'])) == 316, 'allocator comparison')

    diagnostic = obj['display_message'].encode()
    hits = candidates(image, code['borrow_display'])
    candidates_with_text = [a for a in hits if
                            read(image, '.rodata', pc(image, a, 14), len(diagnostic)) == diagnostic]
    require(len(candidates_with_text) == 1, 'unique shlex diagnostic reference')
    shlex, = candidates_with_text
    bind('borrow_display', shlex)
    targets = {'borrow': {24: shlex}, 'boxed': {0: drop, 24: fmt}}
    data = []
    for role in ('borrow', 'boxed'):
        emitted = obj['tables'][role]
        body = bytes.fromhex(emitted['object'])
        require(len(body) == 32 and len(bytes.fromhex(emitted['parent'])) == 88,
                'supertrait extent')
        require(set(map(int, emitted['fields'])) == set(targets[role]), 'all method slots')
        fields = []
        for off, address in targets[role].items():
            objfield = emitted['fields'][str(off)]
            name = code[role + '_display' if off else 'drop']['symbol']
            require(objfield == dict(symbol=name, kind=1, addend=0), 'method correspondence')
            fields.append(dict(offset=off, width=8, kind=8, addend=address, object_symbol=name))
        data.append(dict(address=parents[role] - len(body), section='.data.rel.ro', raw=body.hex(),
                         role=role, relocations=fields))
    # The generic boxed method performs two indirect dispatches. Validate
    # the actual operand forms before interpreting them in this cohort.
    listing = {}
    for role in ('boxed_display', 'borrow_display', 'borrow', 'boxed', 'drop'):
        begin = methods[role]['address']
        body = image.body(begin, methods[role]['comparison']['bytes'])
        listing[role] = {ins.address - begin: ins.mnemonic + ' ' + ins.op_str
                         for ins in MD.disasm(body, begin)}
    require(listing['boxed_display'][7] == 'call qword ptr [rax + 8]' and
            listing['boxed_display'][10] == 'mov rcx, qword ptr [rdx + 0x20]' and
            listing['boxed_display'][21] == 'jmp rcx' and
            listing['borrow'][0] == 'lea rax, [rdi + 0x38]' and
            listing['borrow_display'][7] == 'mov rax, qword ptr [rax + 0x18]' and
            listing['borrow_display'][23] == 'jmp rax', 'Display dispatch shape')
    require(listing['drop'][0] == 'cmp dword ptr [rdi + 8], 2' and
            listing['drop'][6] == 'add rdi, 0x10', 'drop state and payload')
    detail = dict(methods=methods, peers=peers, parent_addresses=parents, constructor_table=table,
                  instructions=listing, boxed_ref_slot=table + 8, quoted_fmt_slot=parents['borrow'] + 32,
                  unresolved_formatter_slot_offset=24,
                  display_message=pc(image, shlex, 14), shlex_candidates=hits,
                  box_candidates=candidates(image, code['boxed_display']),
                  drop_candidates=candidates(image, code['drop']))
    return data, detail


def registered_witness(image, tag):
    base = ITEMS / ('RE-002-node115-tokio-revm-' + tag)
    source = (base / 'body.bin').read_bytes()
    record, = json.loads((base / 'records.json').read_bytes())['records']
    require(digest(source) == record['source_body_sha256'], 'anchor source')
    packet = code_evidence(image, record['start'], source, record['relocations'])
    require(packet['target_sha256'] == record['target_body_sha256'], 'anchor digest')
    return packet


def messages(image, obj):
    decoder = obj['decoder']
    texts = [bytes.fromhex(s['object']) for s in decoder['strings']]
    lengths = bytes.fromhex(decoder['lengths'])
    require([len(x) for x in texts] == list(struct.unpack('<3Q', lengths)), 'compiler lengths')
    # Independent bounds, without using either set of string pointers.
    before = registered_witness(image, 'jump-table')
    after = registered_witness(image, 'bytecode-arc')
    left, right = before['address'], after['address']
    title = pc(image, left, 0x17)
    key = pc(image, left, 0x48)
    end = pc(image, right, 0x79)
    code = image.body(left, 242)
    require(title + 9 == key and code[0x1b:0x20] == b'\xba\x09\x00\x00\x00' and
            code[0x56:0x5b] == b'\xba\x03\x00\x00\x00' and
            read(image, '.rodata', title, 12) == b'JumpTablemap', 'left diagnostic boundary')
    require(pc(image, right, 0xc8) == end and read(image, '.rodata', end, 60)
            == b'internal error: entered unreachable code: invalid Once state', 'right diagnostic boundary')
    cursor = key + 3
    data = []
    for text, role in zip(texts, ('InvalidLength', 'InvalidMagic', 'UnsupportedVersion'), strict=True):
        data.append(dict(address=cursor, section='.rodata', raw=text.hex(), role=role, relocations=[]))
        cursor += len(text)
    require(cursor == end, 'compiler diagnostic extent')

    # Check the independent rmp-serde build's precise 189-byte source template,
    # and both inlined uses of the second pair of tables.
    account = ITEMS / 'RE-009-i3910-account-link' / 'compiler.json'
    custom = json.loads(account.read_bytes())['contract']
    code = bytes.fromhex(custom['raw'])
    fields = [dict(offset=at, kind=kind, width=4, addend=addend)
              for at, kind, addend, _ in custom['fields']]
    anchor = code_evidence(image, 0x3046600, code, fields)
    refs = {at: symbol for at, _, _, symbol in custom['fields']}
    require(bytes.fromhex(custom['values'][refs[50]]['raw']) == lengths and
            custom['values'][refs[61]]['texts'] == [x.decode() for x in texts],
            'contract decoder and enum order')
    paired = []
    for start, site in [(0x3046600, 0x3046632), (0x2a07040, 0x2a077e0), (0x2a098b0, 0x2a0a6ba)]:
        extent = site - start
        sizes = pc(image, start, extent)
        pointers = pc(image, start, extent + 11)
        require(read(image, '.rodata', sizes, len(lengths)) == lengths, 'length table mismatch')
        paired.append(dict(caller=start, first_operand=site, length_table=sizes, pointer_table=pointers))
    require(paired[1]['pointer_table'] == paired[2]['pointer_table'] != paired[0]['pointer_table']
            and paired[1]['length_table'] == paired[2]['length_table'] != paired[0]['length_table'],
            'independent vector pair')
    return data, dict(left=before, right=after, title=title, key=key, end=end, custom=anchor, paired=paired)


def predict(view, pointers, obj):
    tables, trait_info = traits(view, pointers, obj)
    text, text_info = messages(view, obj)
    return dict(data=tables + text, traits=trait_info, messages=text_info)
