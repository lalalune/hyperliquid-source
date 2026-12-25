"""Construct the candidate with the five proposed windows withheld."""
from bisect import bisect_right
from collections import defaultdict
from copy import copy
from pathlib import Path
import json
import re
import struct

import capstone as cs
from capture import image_refs, read, require, resolve, section, sha, uc

ITEMS = Path('research/work-items')
FORWARD = ITEMS / 'RE-011-node115-evm-signed-wire-176a1f0'
COLLECT = ITEMS / 'RE-009-i3910-value-drops' / 'placed.bin'
START = 0x176d6c0
SIZE = 5588
# Used only for censorship and the final holdout check, never as relocation values.
HIDDEN = {
    '.text': (START, SIZE),
    '.rodata': (0x481548, 20),
    '.eh_frame': (0x1080c34, 84),
    '.eh_frame_hdr': (0xbae1c4, 8),
    '.gcc_except_table': (0x19e66c, 189),
}
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def censored(image, byte):
    view = copy(image)
    data = bytearray(image.data)
    for name, (va, length) in HIDDEN.items():
        begin = image._offset(name, va)
        data[begin:begin + length] = bytes([byte]) * length
    view.data = bytes(data)
    view.fdes = {start: row for start, row in image.fdes.items()
                 if row['end'] <= START or start >= START + SIZE}
    view._frames = {}
    return view


def digest_file(path, expected):
    raw = path.read_bytes()
    require(sha(raw) == expected, 'input changed ' + str(path))
    return raw


def mask(template):
    return [(r['offset'], r['width']) for r in template['relocations']]


def identity(template):
    return bytes.fromhex(template['object']), tuple(mask(template))


def source_check(template):
    body = bytes.fromhex(template['object'])
    fields = template['relocations']
    linked = bytes.fromhex(template['linked'])
    require(len(body) == len(linked) and uc.same_code(body, mask(template), linked), 'link mask')
    instructions = list(MD.disasm(body, 0))
    require(sum(i.size for i in instructions) == len(body), 'complete instruction stream')
    valid = set()
    for ins in instructions:
        if ins.mnemonic == 'call' and ins.imm_size == 4:
            valid.add((ins.address + ins.imm_offset, 4))
        if ins.mnemonic in ('lea', 'call', 'mov') and ins.disp_size == 4 and '[rip' in ins.op_str:
            valid.add((ins.address + ins.disp_offset, 2 if ins.mnemonic == 'lea' else 9))
    require(len(valid) == len(fields) == 72, 'root relocation count')
    for r in fields:
        at = r['offset']
        require((at, r['kind']) in valid and r['width'] == 4 and r['addend'] == -4
                and body[at:at + 4] == bytes(4), 'unexpected relocation shape')
        valid.remove((at, r['kind']))
        if r['object_symbol'] in template.get('helpers', {}):
            helper = template['helpers'][r['object_symbol']]
            require(resolve(linked, template['linked_va'], at) == helper['linked_va'], 'link helper edge')
    return instructions


def witnesses(image, template, pointers, imports, plt):
    # Use the actual disjoint collector instruction as the entry witness.
    # The previous research packet used callee semantics when placing it,
    # so its placed bytes are checked separately and supply no addresses.
    origin = 0x176ef00
    caller = image.body(origin, 427)
    require(image.fdes[origin]['end'] == origin + 427, 'collector extent')
    require(caller[0xe3:0xe5] == b'\xff\x15', 'indirect call')
    got = resolve(caller, origin, 0xe5)
    start = pointers[got]
    require(start == START and [k for k, v in pointers.items() if v == start] == [got], 'GOT target')
    strides = {i.address: i.op_str for i in MD.disasm(caller, origin)
               if i.address in (0x176efd0, 0x176efe9, 0x176eff0, 0x176f000)}
    require(list(strides.values()) == ['edx, 0x130', 'r15, 0x130', 'edx, 0x150', 'r14, 0x150'],
            'input/output strides')

    reverse = json.loads(digest_file(FORWARD / 'records.json',
                         'f8dadce4d6a8669cd50fd1911240e886417c179854fd394e1bbab7760440bc30'))
    prior = reverse['windows']['signed']
    require(reverse['node_sha256'] == uc.SHA256, 'wrong inverse version')
    placed = bytearray(digest_file(FORWARD / 'signed.bin', prior['source_sha256']))
    dest = reverse['destinations']
    for r in prior['relocations']:
        offset = r['offset']
        struct.pack_into('<i', placed, offset,
                         dest[r['object_symbol']] + r['addend'] - prior['start'] - offset)
    require(placed == image.body(prior['start'], len(placed)) and sha(placed) == prior['target_sha256'],
            'inverse relocation evidence')
    for slot, addend in reverse['relative_slots'].items():
        require(pointers[int(slot)] == addend, 'inverse dynamic slot')
    message, = [v for k, v in dest.items() if k.startswith('.rodata..Lanon.')]
    location, = [v for k, v in dest.items() if k.startswith('.data.rel.ro.')]
    text = template['message'].encode()
    path = template['filename'].encode()
    loc = bytes.fromhex(template['location'])
    require(read(image, '.rodata', message, len(text)) == text, 'diagnostic contents')
    require(read(image, '.data.rel.ro', location, 24) == loc and
            read(image, '.rodata', pointers[location], len(path)) == path and
            struct.unpack_from('<Q', loc, 8)[0] == len(path), 'source location')
    require(imports[dest['memcpy']] == 'memcpy' and plt[dest['_Unwind_Resume']] == '_Unwind_Resume',
            'dynamic imports')
    info = dict(caller=origin, call=origin + 0xe3, strides=strides, got=got, addend=start,
                inverse=prior['start'], inverse_fields=len(prior['relocations']),
                diagnostic=message, copies=section(image, '.rodata').count(text),
                location=location, path=pointers[location])
    return start, reverse, info


def incoming(image, tracked, pointers):
    """Scan all E8/E9 encodings and verify instruction boundaries for positive hits."""
    base = image.secs['.text']['address']
    text = section(image, '.text')
    raw = defaultdict(list)
    for match in re.finditer(b'[\xe8\xe9]', text):
        end = match.end()
        if end + 4 > len(text) or START - 4 <= base + end - 1 < START + SIZE:
            continue
        dest = resolve(text, base, end)
        if dest in tracked:
            raw[dest].append(base + end - 1)
    # Include address-taken private copies as well as the direct edges.
    addresses = defaultdict(list)
    for match in re.finditer(b'\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]', text):
        end = match.end()
        if end + 4 > len(text) or START - 5 <= base + end - 2 < START + SIZE:
            continue
        dest = resolve(text, base, end)
        if dest in tracked:
            addresses[dest].append(base + end - 2)
    starts = sorted(image.fdes)
    result = {}
    for dest in sorted(tracked):
        callers = []
        for site in raw[dest]:
            owner = starts[bisect_right(starts, site) - 1]
            length = image.fdes[owner]['end'] - owner
            if owner <= site < owner + length:
                # Stop at the candidate instruction. An FDE can include tail padding.
                code = image.body(owner, site + 5 - owner)
                for at, size, mnemonic, _ in MD.disasm_lite(code, owner):
                    if at == site and size == 5 and mnemonic in ('call', 'jmp'):
                        callers.append(site)
        result[dest] = dict(encodings=len(raw[dest]), callers=callers, lea_opcodes=addresses[dest],
                            slots=[k for k, v in pointers.items() if v == dest])
    return result


def templates(image, template, pointers):
    objects = template['helpers']
    lengths = {len(bytes.fromhex(t['object'])) for t in objects.values()}
    by_length = defaultdict(list)
    for va, row in image.fdes.items():
        n = row['end'] - va
        if n in lengths:
            by_length[n].append(va)
    cache = {}
    hits = {}
    for name, record in objects.items():
        code, fields = identity(record)
        if (code, fields) not in cache:
            cache[code, fields] = sorted(va for va in by_length[len(code)]
                                         if uc.same_code(code, fields, image.body(va, len(code))))
        hits[name] = cache[code, fields]
        require(len(hits[name]) > 0, 'missing compiled callee')
    addresses = set().union(*hits.values())
    xrefs = incoming(image, addresses, pointers)
    return hits, xrefs


def cleanup(image, template, reverse, hits, xrefs):
    values = {}
    # Five signed payloads have prior, typed callers in the opposite conversion.
    for name in hits:
        if 'signed..Signed' in name:
            kind, = re.findall(r'Tx(?:Legacy|Eip[0-9]+)', name)
            addr, = [v for k, v in reverse['destinations'].items()
                     if 'drop_in_place' in k and kind in k and 'Signed' in k]
            require(addr in hits[name], 'signed payload template')
            values[name] = addr
        if 'SpecFromIterNested' in name:
            values[name], = hits[name]
    # Two Signed<T> drops call their payload drops directly. Check those edges.
    for name, at in list(values.items()):
        row = template['helpers'][name]
        if 'signed..Signed' not in name:
            continue
        for r in row['relocations']:
            child = r['object_symbol']
            if child in hits:
                address = resolve(image.body(at, len(bytes.fromhex(row['object']))), at, r['offset'])
                require(address in hits[child] and (at + r['offset'] - 1) in xrefs[address]['callers'],
                        'nested signed drop')
                values[child] = address
    # Other copies remain externally used. Excluding the measured body leaves
    # precisely one private copy for each of these three object identities.
    private = {}
    for name, candidates in hits.items():
        if name in values or 'OnceLock' in name:
            continue
        unused = [a for a in candidates if not any(xrefs[a].values())]
        require(len(unused) == 1 and all(xrefs[a]['callers'] for a in candidates if a not in unused),
                'private copy uniqueness')
        values[name], = unused
        private[name] = dict(candidates=len(candidates), unused=unused[0])
    require(len(values) == 11 and len(private) == 3, 'cleanup inventory')
    return values, private


def once(image, template, reverse, hits, xrefs, pointers):
    """Separate hash initialization from the shared hash setter using both callbacks."""
    compiled = {}
    for name, row in template['vtables'].items():
        callbacks = [template['callbacks'][sym] for sym in row['entries']]
        require(len(callbacks) == 2 and identity(callbacks[0]) == identity(callbacks[1]),
                'mismatched callback template')
        code = bytes.fromhex(callbacks[0]['object'])
        if len(code) == 51:
            compiled[name] = 'set'
        else:
            require(code[27:30] == b'\x48\x8d\x96', 'expected signature load')
            offset, = struct.unpack_from('<I', code, 30)
            compiled[name], = [role for role, info in reverse['callbacks'].items()
                               if info['signature'] == offset]
    initializers = [r for r in template['relocations'] if 'OnceLock' in r['object_symbol']]
    require(len(initializers) == 10, 'initializer count')
    all_hits, = set(tuple(hits[r['object_symbol']]) for r in initializers)
    # Use the full contiguous FDE run containing the known hash calls.
    inv = {role: reverse['destinations'][s] for s, role in reverse['hash_roles'].items()}
    first = min(inv.values())
    while first - 73 in all_hits:
        first -= 73
    cluster = []
    while first in all_hits:
        cluster.append(first)
        first += 73
    require(len(cluster) == 10 and set(inv.values()) < set(cluster), 'local initializer run')
    values = {}
    aliases = sorted(set(cluster) - set(inv.values()))
    observations = {}
    unknown = []
    body = bytes.fromhex(template['object'])
    seen_roles = set()
    for r in initializers:
        name, offset = r['object_symbol'], r['offset']
        role = compiled[name]
        if role == 'set':
            unknown.append(r)
            addresses = aliases
        else:
            signature = reverse['callbacks'][role]['signature']
            require(body[offset + 27:offset + 32] == b'\xba' + struct.pack('<I', signature),
                    'payload memcpy size and signature offset disagree')
            values[name] = inv[role]
            addresses = [inv[role]]
            seen_roles.add(role)
        for address in addresses:
            code = image.body(address, 73)
            table, location, got = [resolve(code, address, j) for j in (48, 55, 64)]
            entries = [pointers[table + j] for j in [24, 32]]
            vt = template['vtables'][name]
            require(read(image, '.data.rel.ro', table, 40) == bytes.fromhex(vt['raw'])
                    and [j for j in range(40) if table + j in pointers] == [24, 32],
                    'initializer vtable')
            for dest, method in zip(entries, vt['entries']):
                fragment, fields = identity(template['callbacks'][method])
                require(image.fdes[dest]['end'] - dest == len(fragment) and
                        uc.same_code(fragment, fields, image.body(dest, len(fragment))), 'callback code')
            if role == 'set':
                require(not any(xrefs[address].values()),
                        'setter has another caller')
            else:
                require(reverse['callbacks'][role]['entries'] == entries and
                        reverse['callbacks'][role]['vtable'] == table, 'typed callback pair')
            observations[address] = dict(role=role, table=table, entries=entries, location=location,
                                         got=got, implementation=pointers[got])
    require(seen_roles == set(inv) and len(unknown) == len(aliases) == 5, 'initializer classes')
    require(len({tuple(observations[a]['entries']) for a in aliases}) == 1 and
            len({observations[a]['table'] for a in aliases}) == 5 and
            len({(row['location'], row['got']) for row in observations.values()}) == 1, 'alias identity')
    return values, unknown, aliases, observations


def data_records(image, start, body, template, instructions, witness, auth):
    boundaries = {i.address for i in instructions} | {len(body)}
    # The 4-aligned interstice is fenced by the inverse's diagnostic and
    # another function's independent lea of the following table.
    table = (witness['diagnostic'] + len(template['message'].encode()) + 3) & ~3
    lea = image.body(0x176faa8, 7)
    require(lea[:3] == b'\x48\x8d\x0d' and resolve(lea, 0x176faa8, 3) == table + 20,
            'next table anchor')
    arms = []
    jump = bytearray()
    for r in template['table']:
        require(r['offset'] == len(jump) and r['kind'] == 2 and r['width'] == 4 and
                r['object_symbol'] == template['symbol'], 'table PC32')
        offset = r['addend'] - r['offset']
        require(offset in boundaries and 0 < offset < len(body), 'jump arm boundary')
        jump.extend(struct.pack('<i', start + offset - table))
        arms.append(offset)
    require(len(set(arms)) == len(arms) == 5, 'jump arm count')

    # CIE and LSDA pointer fields are PC-relative. Only the object tail has
    # extra alignment to eight bytes. Retain all ordinary DW_CFA_nop bytes.
    next_frame = image.frame(auth)
    prev_frame = image.frame(0x176cc20)
    raw = bytes.fromhex(template['eh_frame'])
    fields = template['eh_fields']
    require([(r['offset'], r['kind'], r['width'], r['object_symbol'], r['addend']) for r in fields]
            == [(19, 2, 4, 'DW.ref.rust_eh_personality', 0), (40, 2, 4, template['symbol'], 0),
                (49, 2, 4, 'GCC_except_table0', 0)], 'frame relocations')
    cie = next_frame['cie_va']
    require(cie == prev_frame['cie_va'] and raw[:32] == bytes.fromhex(template['cie']) == next_frame['cie']
            and template['personality'] == next_frame['personality'] == 'rust_eh_personality', 'shared CIE')
    cfa = bytes.fromhex(template['cfa'])
    require(raw[48:] == cfa and len(cfa) == 72 and len(uc.trimmed(cfa)) == 68, 'CFI padding')
    require(struct.unpack_from('<III', raw, 36) == (36, 0, len(body)), 'original FDE range')
    frame = bytearray(raw[32:48] + uc.trimmed(cfa))
    fde = next_frame['fde'] - len(frame)
    require(fde == prev_frame['fde'] + len(image._record_bytes(prev_frame['fde'])),
            'frame neighborhood')
    exception = bytes.fromhex(template['lsda'])
    parsed = uc.parse_lsda(exception, 0, len(exception), lambda *_: None)
    require(len(parsed['sites']) == 30 and parsed['types'] == () and
            len(parsed['raw']) == 189 and exception[len(parsed['raw']):] == bytes(3),
            'LSDA size or type action')
    for begin, length, landing, action in parsed['sites']:
        require(begin in boundaries and begin + length in boundaries and landing in boundaries
                and action in (0, 1), 'LSDA call-site or landing boundary')
    lsda = next_frame['lsda_va'] - len(exception)
    struct.pack_into('<IIi', frame, 0, len(frame) - 4, fde + 4 - cie, start - fde - 8)
    struct.pack_into('<i', frame, 17, lsda - fde - 17)

    # Locate the missing sorted header entry only from its two neighbors.
    base = image.secs['.eh_frame_hdr']['address']
    contents = section(image, '.eh_frame_hdr')
    require(contents[:4] == b'\x01\x1b\x03\x3b', 'frame header encoding')

    def row(va):
        pair = struct.pack('<ii', va - base, image.fdes[va]['fde'] - base)
        pos = contents.index(pair, 12)
        require(contents.count(pair) == 1 and (pos - 12) % 8 == 0, 'ambiguous header neighbor')
        return base + pos

    prev = max(va for va in image.fdes if va < start)
    after = min(va for va in image.fdes if va > start)
    hdr = row(prev) + 8
    require(row(after) == hdr + 8, 'frame header gap')
    windows = {
        '.rodata': (table, bytes(jump)),
        '.eh_frame': (fde, bytes(frame)),
        '.eh_frame_hdr': (hdr, struct.pack('<ii', start - base, fde - base)),
        '.gcc_except_table': (lsda, parsed['raw']),
    }
    info = dict(arms=arms, cie=cie, previous_fde=prev_frame['fde'], next_fde=next_frame['fde'],
                previous_code=prev, next_code=after, next_lsda=next_frame['lsda_va'], sites=parsed['sites'],
                removed_object_cfa_nops=len(cfa) - len(uc.trimmed(cfa)), omitted_lsda_fill=3)
    return windows, info


def predict(image, template):
    """All image access here and below is to the censored view."""
    instructions = source_check(template)
    pointers, imports, plt = image_refs(image)
    start, reverse, witness = witnesses(image, template, pointers, imports, plt)
    hits, xrefs = templates(image, template, pointers)
    values, private = cleanup(image, template, reverse, hits, xrefs)
    hashed, unknown, aliases, observations = once(image, template, reverse, hits, xrefs, pointers)
    values.update(hashed)
    body = bytearray.fromhex(template['object'])
    auth, = [v for name, v in values.items() if 'SpecFromIterNested' in name]
    data, metadata = data_records(image, start, body, template, instructions, witness, auth)
    fields = []
    for r in template['relocations']:
        symbol = r['object_symbol']
        if r in unknown:
            continue
        if symbol.startswith('.rodata.'):
            dest = data['.rodata'][0]
        elif symbol.startswith('anon.'):
            dest = witness['diagnostic' if '.0.llvm.' in symbol else 'location']
        elif symbol in values:
            dest = values[symbol]
        else:
            dest = reverse['destinations'][symbol]
        delta = dest + r['addend'] - start - r['offset']
        struct.pack_into('<i', body, r['offset'], delta)
        item = dict(offset=r['offset'], target=dest, kind=r['kind'], displacement=delta)
        if dest in pointers:
            item['relative_addend'] = pointers[dest]
        fields.append(item)
    require(len(fields) == 67 and len(unknown) == 5, 'preserved mask')
    records = dict(collector_and_inverse=witness, candidate_sets=hits, external_edges=xrefs,
                   selected_helpers=values, private_cleanup=private, initializers=observations,
                   placements=fields, relocations=unknown, aliases=aliases, metadata=metadata)
    return bytes(body), data, records
