"""RE-005 #3912. Recover the two MultiSig writers with an inlined payload."""
import argparse
import io
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.with_name('RE-005-i3912-multisig-rmp-link')))
import multisig_placement as peers
from signature_replay import SHA, TARGET, model, need, sha
from signature_pairs import children, dest, extent
from byte_progress import compare

BUILD = HERE.parents[2] / 'work/action-wire-115/multisig-outer'
# Entry, FDE length, Action dispatcher, caller PC, collection, Signature.
ROUTES = {
    'collection': (0x2d45780, 754, 0x2bce570, 0x2bd0acc, 0x2272fc0, 0x2dd2be0),
    'sequence': (0x4d91dd0, 728, 0x4d84400, 0x4d8695d, 0x527bc60, 0x53d7120),
}
GROUPS = (('..MultiSigAction$GT$9serialize', ('signatureChainId', 'signatures', 'payload')),
          ('..MultiSigPayload$GT$9serialize', ('multiSigUser', 'outerSigner', 'action')),
          ('', ('UnvalidatedCollection',)))
KEYS = {k for _, group in GROUPS for k in group}
CALLS = ('write_map_len', 'write_array_len', 'write_str', 'serialize_newtype_struct', 'collect_seq')


def extract(program):
    """Read linked rustc symbols and .rela.text before looking at any node bytes."""
    from elftools.elf.elffile import ELFFile
    elf = ELFFile(io.BytesIO(program))
    symbols = elf.get_section_by_name('.symtab')
    fn, = [s for s in symbols.iter_symbols() if '..MultiSigAction$' in s.name
           and '9serialize17h' in s.name and s['st_info']['type'] == 'STT_FUNC']
    base = fn['st_value']
    text = elf.get_section(fn['st_shndx'])
    i = base - text['sh_addr']
    body = text.data()[i:i+fn['st_size']]
    ro = elf.get_section_by_name('.rodata')
    funcs = {s['st_value']: s.name for s in symbols.iter_symbols()
             if s['st_info']['type'] == 'STT_FUNC' and s['st_size']}
    fields = []
    for r in elf.get_section_by_name('.rela.text').iter_relocations():
        off = r['r_offset'] - base
        if not 0 <= off < len(body):
            continue
        symbol = symbols.get_symbol(r['r_info_sym'])
        addr = dest(body, base, off)
        need(addr == symbol['st_value'] + r['r_addend'] + 4, 'compiler field')
        name = symbol.name
        if r['r_info_type'] == 2:
            pos = addr - ro['sh_addr']
            need(0 <= pos < ro['sh_size'], 'compiler literal section')
            role, = [k for k in KEYS if ro.data().startswith(k.encode(), pos)]
        else:
            need(r['r_info_type'] == 4 and body[off-1] == 0xe8 and addr in funcs, 'compiler call')
            if symbol['st_info']['type'] == 'STT_SECTION':
                need(symbol['st_shndx'] == fn['st_shndx'], 'call section')
                name = funcs[addr]
            else:
                need(symbol['st_info']['type'] == 'STT_FUNC' and r['r_addend'] == -4, 'callee')
            roles = [op for op in CALLS if op+'17h' in name]
            roles += [ty for ty in ('U256', 'Address', 'H160', 'Action')
                      if '..'+ty+'$' in name and '9serialize17h' in name]
            role, = roles
        fields.append(dict(offset=off, width=4, kind=r['r_info_type'], role=role,
                           symbol=name, section_relative=symbol['st_info']['type'] == 'STT_SECTION',
                           symbol_start=symbol['st_value'],
                           addend=r['r_addend'], source_address=addr))
    return dict(symbol=fn.name, start=base, body_sha256=sha(body), fields=fields), body


def build_inputs():
    specs, files = {}, {}
    for kind in ROUTES:
        first, second = [(BUILD/run/kind).read_bytes() for run in ('first', 'second')]
        need(first == second, 'repeat link drift')
        spec, body = extract(first)
        need((spec, body) == extract(second), 'repeat extraction')
        specs[kind] = spec
        files[kind+'.hex'] = body.hex()+'\n'
    return specs, files


def key_peers(start, rows, fields, resolve, collection):
    witnesses = {}
    for suffix, keys in GROUPS:
        if not suffix and not collection:
            continue
        roles = [('literal', k.encode().hex()) for k in keys]
        eligible = [s for s, row in rows.items() if row['symbol'].endswith(suffix)
                    and all(role in fields[s] for role in roles)]
        pair = sorted(eligible, key=lambda s: (abs(s-start), s))[:2]
        need(len(pair) == 2, 'missing key pair')
        for key, role in zip(keys, roles):
            calls = [(s, off, addr) for s in pair for off, addr in resolve(s, role)]
            address = peers.consensus([addr for _, _, addr in calls], key, 2)
            witnesses[key] = dict(sites=calls, address=address)
    return witnesses


def address_calls(image, string, rows, archive):
    # Each family contains three indistinguishable H160 encoders. Identify
    # the first field by the Address peer. Look for the unused copy separately.
    variants = {}
    for s, end in image.fde_ends.items():
        if end != s+114:
            continue
        body = extent(image, s)
        if (body[61:63] == b'\xff\x15' and body[73] == 0xe8
                and dest(body, s, 74) == string and dest(body, s, 63) == 0x64e4d08):
            variants[s] = body
    need(len(variants) == 3, 'H160 candidates')
    address, = [s for s in variants if s in rows
                and rows[s]['symbol'].endswith('..Address$GT$9serialize')]
    original = peers.checked(image, rows[address], archive)
    for body in variants.values():
        need(compare(body, original, rows[address]['relocations'])['relocation_qualified'],
             'H160 shape')
    return address, variants.keys()


def outside_calls(image, addresses):
    # An E8 match is a candidate xref only. Preserve its bytes' location.
    section = image.named['.text']
    base, offset = section['address'], section['offset']
    text = image.blob[offset:offset+section['size']]
    refs = {a: [] for a in sorted(addresses)}
    pc = text.find(b'\xe8')
    while 0 <= pc < len(text)-4:
        addr = dest(text, base, pc+1)
        if addr in refs:
            refs[addr].append(base+pc)
        pc = text.find(b'\xe8', pc+1)
    return refs


def caller_tags(image, action, dispatch, pc):
    # The tag contains four static (pointer, length) pairs in stack slots.
    tags = {}
    for i, tag in enumerate(('Action', 'MultiSig', 'type', 'multiSig')):
        pos = pc-97+21*i
        need(action[pos:pos+3] == b'\x48\x8d\x05', 'tag pointer')
        addr = dest(action, dispatch, pos+3)
        stack = bytes.fromhex('48894424') + bytes([8+16*i])
        stack += bytes.fromhex('48c74424') + bytes([16+16*i]) + struct.pack('<I', len(tag))
        need(action[pos+7:pos+21] == stack and peers.read(image, addr, len(tag)) == tag.encode(),
             'tag value')
        tags[tag] = addr
    return tags


def anchors(image):
    rows, fields, resolve = peers.external(image)
    archive = (peers.ALT/'bodies.bin').read_bytes()
    candidates, facts = {}, {}
    for kind, (start, _, dispatch, site, parent, sig) in ROUTES.items():
        action = extent(image, dispatch)
        pc = site-dispatch
        need(action[pc] == 0xe8 and dest(action, dispatch, pc+1) == start, 'dispatcher call')
        seq = extent(image, parent)
        sites = [parent+i for i in range(len(seq)-4) if seq[i] == 0xe8 and dest(seq, parent, i+1) == sig]
        need(len(sites) >= 2, 'missing Signature loop')
        _, writers = children(image, sig, None)
        roles = {k: writers[k] for k in ('write_map_len', 'write_array_len', 'write_str', 'U256')}
        roles['Action'] = dispatch
        roles['serialize_newtype_struct' if kind == 'collection' else 'collect_seq'] = parent
        roles['Address'], candidates[kind] = address_calls(image, roles['write_str'], rows, archive)
        keys = key_peers(start, rows, fields, resolve, kind == 'collection')
        roles.update({key: witness['address'] for key, witness in keys.items()})
        facts[kind] = dict(dispatch_site=site, tags=caller_tags(image, action, dispatch, pc),
                           signature=sig, loop_sites=sites,
                           key_peers=keys, bindings=roles)
    refs = outside_calls(image, set().union(*candidates.values()))
    for kind, group in candidates.items():
        f = facts[kind]
        # The only copy without an outside E8 witness is the outer signer.
        unused, = [s for s in group if not refs[s]]
        need(unused != f['bindings']['Address'], 'Address is unreferenced')
        f['bindings']['H160'] = unused
        f['address_references'] = {s: refs[s] for s in group}
    return facts


def predict(node, fill):
    data = bytearray(node.blob)
    for start, size, *_ in ROUTES.values():
        need(node.exact_fde(start) == (start, start+size), 'outer FDE')
        pos = node.offset(start)
        data[pos:pos+size] = bytes([fill])*size
    return anchors(model.Image(bytes(data)))


def place(kind, spec, body, roles):
    start, size, *_ = ROUTES[kind]
    need(sha(body) == spec['body_sha256'] and len(body) == size, 'Rust section')
    need(set(roles) == {r['role'] for r in spec['fields']}, 'field roles')
    placed = bytearray(body)
    for field in spec['fields']:
        off, role = field['offset'], field['role']
        addr = dest(body, spec['start'], off)
        need(addr == field['source_address'] == field['symbol_start'] + field['addend'] + 4,
             'source edge')
        need(field['width'] == 4 and field['kind'] == (2 if role in KEYS else 4), 'field type')
        if role not in KEYS:
            need(body[off-1] == 0xe8 and (field['section_relative'] or field['addend'] == -4), 'call edge')
        struct.pack_into('<i', placed, off, roles[role]-(start+off+4))
    return bytes(placed)


def analyze(node, specs, sources):
    facts = predict(node, 0)
    need(facts == predict(node, 255), 'held text influenced bindings')
    results, placed = {}, bytearray()
    for kind, (start, size, *_) in ROUTES.items():
        spec = specs[kind]
        body = sources[kind]
        output = place(kind, spec, body, facts[kind]['bindings'])
        target = extent(node, start)
        before = compare(body, target, spec['fields'])
        need(before['relocation_qualified'] and output == target, 'outer writer mismatch '+kind)
        shifts = []
        for field in spec['fields']:
            off = field['offset']
            wrong = bytearray(output)
            struct.pack_into('<i', wrong, off, dest(output, start, off)+8-(start+off+4))
            need(wrong != target, 'shift accepted')
            shifts.append(off)
        results[kind] = dict(start=start, end=start+size, offset=len(placed),
                             body_sha256=sha(output), before=before, after=compare(output, target, []),
                             anchors=facts[kind], rejected_shifts=shifts)
        placed += output
    return dict(target_sha256=SHA, records=results), bytes(placed)


def render(record):
    return json.dumps(record, indent=2)+'\n'


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    specs, files = build_inputs()
    files['compiler.json'] = render(specs)
    sources = {k: bytes.fromhex(files[k+'.hex']) for k in ROUTES}
    report, encoded = analyze(model.load_image(TARGET, SHA), specs, sources)
    files.update({'comparison.json': render(report), 'placed.hex': encoded.hex()+'\n'})
    for filename, text in files.items():
        if args.write:
            (HERE/filename).write_text(text, encoding="utf-8")
        need((HERE/filename).read_text(encoding="utf-8") == text, 'drift in '+filename)
    print('node115', SHA)
    for kind, row in report['records'].items():
        print(kind, hex(row['start']), row['before']['raw_equal_bytes'], '->',
              row['after']['raw_equal_bytes'], 'raw bytes, rejected shifts', len(row['rejected_shifts']))
