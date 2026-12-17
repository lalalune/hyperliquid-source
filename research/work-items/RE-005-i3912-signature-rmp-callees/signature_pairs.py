"""Verify compiler relocations in the two linked serializers against node #115."""
import io
import json
import struct
from signature_replay import ENTRIES, HERE, PARENTS, SHA, TARGET, Writer, model, need, sha
from byte_progress import compare

FIELDS = {52: 'write_map_len', 102: 'write_array_len', 127: 'r', 140: 'write_str',
          166: 'U256', 196: 's', 209: 'write_str', 232: 'U256',
          258: 'v', 271: 'write_str', 293: 'write_uint'}
DESTINATIONS = {
    'collection': (0x3d4f6d0, 0x3d50270, 0x41c6110, 0x41fa1b0, 0x3d517e0),
    'sequence': (0x57ce100, 0x57ceba0, 0x57cf860, 0x57c11a0, 0x57d00b0)
}
ROLES = ('write_map_len', 'write_array_len', 'write_str', 'U256', 'write_uint')


def read(image, start, size):
    offset = image.offset(start)
    return image.blob[offset:offset+size]


def extent(image, start):
    end = image.exact_fde(start)[1]
    text = image.named['.text']
    need(text['address'] <= start < end <= text['address'] + text['size'], 'text FDE')
    return read(image, start, end - start)


def dest(body, start, field):
    return start + field + 4 + struct.unpack_from('<i', body, field)[0]


def children(image, va, kind):
    body = extent(image, va)
    need(len(body) == 389, 'serializer extent')
    addresses = {off: dest(body, va, off) for off in FIELDS}
    roles = {}
    for field, role in FIELDS.items():
        target = addresses[field]
        if len(role) == 1:
            sec = image.named['.rodata']
            need(sec['address'] <= target < sec['address'] + sec['size'] and
                 read(image, target, 1) == role.encode(), 'key ' + role)
        else:
            need(body[field-1] == 0xe8 and roles.setdefault(role, target) == target,
                 'changed call ' + role)
    need(len(set(roles.values())) == len(ROLES), 'merged writers')
    if kind:
        need(tuple(roles[key] for key in ROLES) == DESTINATIONS[kind], 'callee assignment')
        parent, *calls = PARENTS[va]
        caller = extent(image, parent)
        for site in calls:
            need(caller[site-parent] == 0xe8 and dest(caller, parent, site-parent+1) == va,
                 'collection call')
    return addresses, roles


def extract(kind, node, program):
    from elftools.elf.elffile import ELFFile
    rust = model.Image(program)
    elf = ELFFile(io.BytesIO(program))
    syms = elf.get_section_by_name('.symtab')
    funcs = {s.name: s for s in syms.iter_symbols() if s['st_info']['type'] == 'STT_FUNC'}
    symbol, = [s for name, s in funcs.items() if kind + '..Signature' in name and
               '9serialize17h' in name and s['st_size'] == 389]
    start = symbol['st_value']
    va = ENTRIES[kind]
    source, target = extent(rust, start), extent(node, va)
    refs, roles = children(rust, start, None)
    actual, targets = children(node, va, kind)
    rels, edges = [], []
    for rel in elf.get_section_by_name('.rela.text').iter_relocations():
        off = rel['r_offset'] - start
        if not 0 <= off < len(source):
            continue
        name = FIELDS[off]
        s = syms.get_symbol(rel['r_info_sym'])
        typ = rel['r_info_type']
        need(typ == (2 if len(name) == 1 else 4) and
             refs[off] == s['st_value'] + rel['r_addend'] + 4, 'linker field')
        if typ == 4:
            need(rel['r_addend'] == -4 and name in s.name and s['st_info']['type'] == 'STT_FUNC' and
                 s['st_size'] == len(extent(rust, refs[off])), 'callee symbol ' + name)
        rels.append(dict(offset=off, width=4, kind=typ, addend=rel['r_addend']))
        edges.append(dict(offset=off, role=name, symbol=s.name, symbol_start=s['st_value'],
                          source=refs[off], target=actual[off]))
    need([r['offset'] for r in rels] == list(FIELDS), 'compiler relocation list')
    metrics = compare(source, target, rels)
    need(metrics['relocation_qualified'] and metrics['equal_non_relocation_bytes'] == 345,
         'non-relocation mismatch')
    callees = {}
    for role in ROLES:
        a, b = extent(rust, roles[role]), extent(node, targets[role])
        callees[role] = dict(source=roles[role], source_bytes=len(a), source_sha256=sha(a),
                             target=targets[role], target_bytes=len(b), target_sha256=sha(b),
                             raw_equal=a == b)
    allocations = [funcs['_rjem_'+name]['st_value']
                   for name in ('malloc', 'mallocx', 'realloc', 'rallocx')]
    return (dict(start=va, end=va+len(target), parent_and_calls=PARENTS[va],
                 symbol=symbol.name, source_start=start, source_body_sha256=sha(source),
                 target_body_sha256=sha(target), relocations=rels, edges=edges,
                 callees=callees, comparison=metrics), source, Writer(rust, allocations))


def check_record(node, kind, row, body):
    start = ENTRIES[kind]
    target = extent(node, start)
    fields, _ = children(node, start, kind)
    need(row['parent_and_calls'] == list(PARENTS[start]), 'parent call sites')
    need(row['start'] == start and row['end'] == start+len(target) and
         row['source_body_sha256'] == sha(body) and row['target_body_sha256'] == sha(target)
         and kind+'..Signature' in row['symbol'], 'function provenance')
    need(row['relocations'] == [dict(offset=k, width=4, kind=(2 if len(v)==1 else 4),
                                     addend=e['source']-e['symbol_start']-4)
                                 for (k, v), e in zip(FIELDS.items(), row['edges'])], 'mask scope')
    report = compare(body, target, row['relocations'])
    need(report['relocation_qualified'] and report == row['comparison'], 'comparison')
    need([e['offset'] for e in row['edges']] == list(FIELDS), 'edge list')
    for edge in row['edges']:
        off = edge['offset']
        role = FIELDS[off]
        need(edge['role'] == role and edge['target'] == fields[off] and
             edge['source'] == dest(body, row['source_start'], off), 'call or key binding')
        if len(role) > 1:
            callee = row['callees'][role]
            raw = extent(node, fields[off])
            need(callee['target'] == edge['target'] and callee['source'] == edge['source']
                 and callee['target_bytes'] == len(raw) and callee['target_sha256'] == sha(raw)
                 and role in edge['symbol'], 'callee evidence')


def check_packet(node):
    report = json.loads((HERE/'comparison.json').read_text())
    need(report['target'] == SHA, 'target')
    rows = report['writers']
    bodies = [(HERE/(k+'.hex')).read_text().strip() for k in ENTRIES]
    need(len(set(bodies)) == len(set(r['symbol'] for r in rows.values())) == 2,
         'reused serializer')
    for kind, body in zip(ENTRIES, bodies):
        check_record(node, kind, rows[kind], bytes.fromhex(body))
    return rows


if __name__ == '__main__':
    check_packet(model.load_image(TARGET, SHA))
    print('Verified two #115 signature serializer bodies, 16 calls and six field keys.')
