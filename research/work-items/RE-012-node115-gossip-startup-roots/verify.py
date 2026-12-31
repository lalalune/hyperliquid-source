"""RE-012. Authenticate the root selector and two non-validator startup error callers."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / 'tools'), str(HERE.parent / 'RE-002-node115-std-census')]
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require
from census import object_functions
from elf_index import sections

ADAPTER = 0x2af6530
TWIN = 0x2cbfc40
TEXT = b'/error loading gossip config for non-validator: \xc0\x00'
# (site, opcode, expected signed RIP destination)
EDGES = [
    (0x2af46b4, 'ff15', 0x64e74d0), (0x2cbbda8, 'ff15', 0x64e74d0),
    (0x2af46c2, '0f85', 0x2af5e5f), (0x2cbbdb6, '0f85', 0x2cbee0f),
    (0x2af5ec4, 'e8', ADAPTER), (0x2cbee69, 'e8', TWIN),
    (0x5644ffc, '0f81', 0x56453e4), (0x5645019, '0f1005', 0x92a866),
    (0x5645024, '0f1005', 0x92a85b), (0x5645036, 'ff15', 0x64e0950),
    (0x5645052, '0f84', 0x5645494), (0x56450c3, 'e8', 0x57d25e0),
    (0x56450d4, '0f85', 0x5645980), (0x5645498, '488d0d', 0x9287b4),
    (0x5645b94, 'e9', 0x5645408), (0x5645dce, '488d3d', 0x92a75d),
    (0x57d263d, 'e8', 0x50dbcb0),
    (0x50dbe26, 'e8', 0x50dd470), (0x50dbe5a, 'e8', 0x50dd4f0),
    (0x50dbedb, 'e8', 0x50dd610), (0x50dbfa9, 'e8', 0x50dd570),
    (0x50dd4a1, '488d3d', 0x43dbe3), (0x50dd521, '488d3d', 0x43aa89),
    (0x50dd59c, '488d3d', 0x438861), (0x50dd640, '488d3d', 0x434554),
    (0x564ad77, '488d0d', 0x92882c), (0x564b153, '488d15', 0x4450ea),
    (0x564b1e2, '488d15', 0x44bf5f), (0x564b010, '488d15', 0x4450ac),
]
DATA = {
    0x92a85b: b'override_gossip_config.json',
    0x92a75d: b'assertion failed: !res.read().root_node_ips.is_empty()',
    0x432c30: TEXT, 0x4450ea: b'\x15Missing config file: \xc0\x00',
    0x44bf5f: b'\x15Invalid config file (\xc0\x03): \xc0\x00',
    0x4450ac: b'\x12Gossip RPC error: \xc0\x00',
    0x43dbe3: b'\x06read: \xc0\x02: \xc0\x00',
    0x43aa89: b'\x10read_to_string: \xc0\x02: \xc0\x00',
    0x438861: b'\x10rmp_from_slice: \xc0\x02: \xc0\x00',
    0x434554: b'\x16serde_json::from_str: \xc0\x02: \xc0\x00',
}
SAMPLES = [
    (0x5644fe1, 0x5645002), (0x5645036, 0x5645058), (0x56450c3, 0x56450da),
    (0x5645399, 0x56453e4), (0x56453e4, 0x5645467), (0x5645494, 0x56454ee),
    (0x5645932, 0x564596b), (0x5645b1a, 0x5645b99), (0x5645c56, 0x5645c64),
    (0x564ad60, 0x564ad87), (0x2af46b4, 0x2af46c8), (0x2af5e5f, 0x2af5ec9),
    (0x2cbbda8, 0x2cbbdbc), (0x2cbee0f, 0x2cbee6e),
]
TARGET_OPERANDS = {18: (9, 0x64e6e88), 30: (2, 0x432c30), 37: (2, 0x6448130),
                   48: (9, 0x64df6b8), 61: (4, 0x2aaf620), 69: (4, 0x63f0a50)}


def read(im, addr, n):
    i = im.offset(addr)
    return im.blob[i:i+n]


def rel32(code, addr, field):
    return addr + field + 4 + struct.unpack_from('<i', code, field)[0]


def plt_symbol(im, addr):
    ins = read(im, addr, 6)
    require(ins[:2] == b'\xff\x25', 'PLT transfer')
    slot = rel32(ins, addr, 2)
    table = im.named['.rela.plt']
    for ptr, info, _ in struct.iter_unpack('<QQq', read(im, table['address'], table['size'])):
        if ptr == slot and info & 0xffffffff == 7:
            row = im.named['.dynsym']['address'] + (info >> 32) * 24
            index, = struct.unpack('<I', read(im, row, 4))
            return read(im, im.named['.dynstr']['address'] + index, 40).split(b'\0')[0].decode()
    raise ValueError('missing jump slot')


def verify_table(table):
    offsets = struct.unpack('<4i', table)
    arms = [0x9287b4 + x for x in offsets]
    require(arms == [0x56454a8, 0x5645b1a, 0x5645b41, 0x56454a8], 'chain arms')
    return [hex(x) for x in arms]


def target(im):
    proof = []
    for a, prefix, dst in EDGES:
        op = bytes.fromhex(prefix)
        code = read(im, a, len(op) + 4)
        require(code.startswith(op) and rel32(code, a, len(op)) == dst, f'edge at {a:#x}')
        proof.append(dict(site=hex(a), raw=code.hex(), dest=hex(dst)))
    for a, b in DATA.items():
        require(read(im, a, len(b)) == b, f'literal at {a:#x}')
    slots = {0x64e74d0: 0x5644fd0, 0x64e6e88: 0x564ad60, 0x64df6b8: 0x1680e80,
             0x64e0950: 0x1500d20, 0x64df4a0: 0x635de30}
    for slot, dst in slots.items():
        require(im.relative()[slot] == dst, f'slot {slot:#x}')
    for va, data in {0x5644ff1: '48f7d8', 0x5645423: '66c78424680100000100',
                     0x56453db: '41c60741', 0x56454d1: '41c60740', 0x5645932: '41c60744',
                     0x5645b34: 'c700365feb7eb901000000', 0x5645b5b: '48b90de785ca36f9a0a5488908b902000000',
                     0x2af46ba: '80bc243003000044', 0x2cbbdae: '80bc244001000044'}.items():
        require(read(im, va, len(data)//2).hex() == data, f'operand {va:#x}')
    table = read(im, 0x9287b4, 16)
    names = ('Local', 'Sandbox', 'Testnet', 'Mainnet')
    display = [0x92882c + x for x in struct.unpack('<22i', read(im, 0x92882c, 88))]
    require([display[i] for i in (1, 18, 19)] == [0x564afea, 0x564b12d, 0x564b1a4], 'Display dispatch')
    fdes = []
    for start in sorted({im.fde(a)[0] for a, _, _ in EDGES} | {ADAPTER, TWIN, 0x2aaf620}):
        _, end = im.exact_fde(start)
        fdes.append(dict(start=hex(start), end=hex(end), file_offset=im.offset(start),
                         sha256=digest(read(im, start, end-start))))
    adapters = []
    for start, loc in [(ADAPTER, 0x6448130), (TWIN, 0x644e428)]:
        _, end = im.exact_fde(start)
        code = read(im, start, end-start)
        for offset, (_, dest) in TARGET_OPERANDS.items():
            if start == TWIN and offset > 48:
                continue
            require(rel32(code, start, offset) == (loc if offset == 37 else dest), 'adapter binding')
        position = im.location(loc, im.relative())
        require(tuple(position) == ('node/src/startup.rs', 355, 17), 'native panic location')
        adapters.append(dict(va=hex(start), location=position, raw=code.hex()))
    require(plt_symbol(im, 0x63f0a50) == '_Unwind_Resume', 'unwind symbol')
    return dict(chain_table=table.hex(), cases=dict(zip(names, verify_table(table))),
                diagnostics=[hex(a) for a in display], fdes=fdes, adapters=adapters,
                samples={hex(a): read(im, a, b-a).hex() for a,b in SAMPLES},
                data={hex(a): b.hex() for a,b in DATA.items()}, edges=proof,
                relative={hex(a): hex(b) for a,b in slots.items()})


def compile_record(obj):
    """Return the adapter body, its relocation masks, pinned bindings and unpinned observations.

    The NodeError Display and drop sizes and the panic Location line describe
    the evolving reconstruction, not #115: unrelated edits moved them from
    1,327 bytes and line 69 to 1,488 bytes and line 101 while the 73-byte
    adapter stayed equal. Both builds must agree on them; records.json does
    not pin them.
    """
    secs = sections(obj)
    data = {s['name']: obj[s['offset']:s['offset']+s['size']] for s in secs}
    names = data['.strtab']
    syms = []
    for idx, _, _, sec, value, size in struct.iter_unpack('<IBBHQQ', data['.symtab']):
        label = names[idx:names.index(0, idx)].decode()
        section = secs[sec]['name'] if 0 < sec < len(secs) else ''
        syms.append((label or section, section, value, size))
    (symbol, body, fields), = [(n, body, fields) for ns, body, fields in object_functions(obj)
                              for n in ns if '26non_validator_gossip_error' in n]
    section, = [s for n,s,_,_ in syms if n == symbol]
    require(len(body) == 73 and data[section] == body, 'complete source FUNC')
    require([(off, k) for off, k, _ in fields] == [(o, k) for o,(k,_) in TARGET_OPERANDS.items()],
            'relocation fields')
    masks, references, observed = [], [], {}
    for off, info, add in struct.iter_unpack('<QQq', data['.rela' + section]):
        label, name, value, size = syms[info >> 32]
        kind, dst = TARGET_OPERANDS[off]
        require(info & 0xffffffff == kind and add == -4, 'type or addend')
        masks.append(dict(offset=off, kind=kind, width=4, addend=add))
        ref = dict(offset=off, target=hex(dst))
        if off == 30:
            require(data[name][value:value+len(TEXT)] == TEXT, 'panic template')
            ref['literal_equal'] = True
        elif off == 37:
            length, line, column = struct.unpack_from('<QII', data[name], value+8)
            (pos, ptr, disp), = struct.iter_unpack('<QQq', data['.rela'+name])
            require(pos == value and ptr & 0xffffffff == 1, 'source Location relocation')
            _, sec, addr, _ = syms[ptr >> 32]
            path = data[sec][addr+disp:addr+disp+length].decode()
            require(path.endswith('gossip_config/startup.rs'), 'source Location file')
            ref['location_file'] = path
            observed['location'] = [path, line, column]
        else:
            fragment = {18:'NodeError$u20$as$u20$core..fmt..Display', 48:'9panic_fmt',
                        61:'drop_in_place$LT$node_runtime..error..NodeError', 69:'_Unwind_Resume'}[off]
            require(fragment in label, 'unexpected helper')
            ref['source'] = fragment
            if off in (18, 61):
                observed[f'source_size_{off}'] = len(data[name])
        references.append(ref)
    return body, masks, references, observed


def controls(src, tgt, rels, table):
    masked = {r['offset'] + i for r in rels for i in range(4)}
    require(len(masked) == 24, 'field overlap')
    for pos in range(len(src)):
        changed = bytearray(tgt)
        changed[pos] ^= 1
        require(compare(src, changed, rels)['relocation_qualified'] == (pos in masked), 'mask control')
        if pos in masked:
            field, = [r['offset'] for r in rels if 0 <= pos-r['offset'] < 4]
            require(rel32(changed, ADAPTER, field) != TARGET_OPERANDS[field][1], 'binding control')
    for pos in range(16):
        mutant = bytearray(table)
        mutant[pos] ^= 1
        try:
            verify_table(mutant)
        except ValueError:
            continue
        raise AssertionError('mutated chain route accepted')
    return dict(non_relocation_rejected=len(src)-len(masked), changed_binding_detected=len(masked),
                table_rejected=len(table))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('objects', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    im = load_image()
    proof = target(im)
    require(args.objects[0].resolve() != args.objects[1].resolve(), 'separate builds')
    one, two = [compile_record(p.read_bytes()) for p in args.objects]
    require(one == two, 'two-build comparison')
    body, rels, refs, observed = one
    captured = bytes.fromhex(proof['adapters'][0]['raw'])
    result = compare(body, captured, rels)
    require(result['relocation_qualified'], 'unmatched instruction')
    rec = dict(start=ADAPTER, end=ADAPTER+len(captured), source_offset=0, source_body_sha256=digest(body),
               target_body_sha256=digest(captured), comparison=result, relocations=rels, references=refs)
    doc = dict(target_sha256=SHA256, records=[rec], **proof,
               controls=controls(body, captured, rels, bytes.fromhex(proof['chain_table'])))
    for filename, text in [('records.json', json.dumps(doc, indent=2, sort_keys=True)+'\n'), ('rebuilt.hex', body.hex()+'\n')]:
        if args.write:
            (HERE / filename).write_text(text)
        require((HERE / filename).read_text() == text, f'evidence drift in {filename}')
    print(SHA256, len(proof['fdes']), 'FDEs checked, two builds,', result, doc['controls'])
    print('unpinned reconstruction observations:', observed)


if __name__ == '__main__':
    main()
