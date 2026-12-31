"""RE-009 #3910 · static comparison of both archive index hash lookups."""
import argparse
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TX = ROOT / 'research/work-items/RE-009-i3910-archive-tx-placement'
sys.path.insert(0, str(TX))
import check as tx
from check import SHA, one, prior, require, sha, word
import visitor as elf

START = 0x2698b20
WINDOW_PREFIX = 'node115-fp-storage-index-number-2698b20'


def objects(deps):
    for path in sorted(deps.glob('*.rcgu.o')):
        with path.open('rb') as f:
            yield ELFFile(f)


def error_data(deps, symbol):
    """Follow the external data symbol to its byte string across codegen units."""
    for obj in objects(deps):
        syms = obj.get_section_by_name('.symtab')
        defs = [s for s in syms.get_symbol_by_name(symbol) or [] if s['st_shndx'] != 'SHN_UNDEF']
        if not defs:
            continue
        s = one(defs)
        section = obj.get_section(s['st_shndx'])
        raw = section.data()
        require(s['st_value'] == 0 and s['st_size'] == len(raw) == 24, 'error layout')
        r = one(obj.get_section_by_name('.rela' + section.name).iter_relocations())
        require((r['r_offset'], r['r_info_type'], r['r_addend']) == (0, 1, 0), 'data relocation')
        ref = syms.get_symbol(r['r_info_sym'])
        msg = obj.get_section(ref['st_shndx']).data()
        require(ref['st_value'] == 0 and msg == b'failed to fill whole buffer', 'EOF text')
        require(raw == struct.pack('<QQQ', 0, len(msg), 37), 'EOF record')
        return raw, msg
    raise ValueError('missing error data')


def number_dispatch(deps, refs):
    # Follow the actual compiler reference, including the hash suffix.
    name = refs[0x244][0]
    start = 0x348e980
    edges, native, _ = elf.compare(deps, name, start, 798)
    require(edges[0x18] == ('.rodata.'+name, 2, -4) and edges[0x243] == refs[0x1fb],
            'numeric table and error data')
    base = start+0x1c+word(native, 0x18)
    dest = start+0x247+word(native, 0x243)
    for obj in objects(deps):
        rs = obj.get_section_by_name('.rela.rodata.'+name)
        if not rs:
            continue
        syms = obj.get_section(rs['sh_link'])
        jumps = []
        for r in rs.iter_relocations():
            off = 4*len(jumps)
            sym = syms.get_symbol(r['r_info_sym'])
            require(obj.get_section(sym['st_shndx']).name == '.text.'+name and
                    sym['st_value'] == 0 and r['r_offset'] == off and r['r_info_type'] == 2,
                    'switch target')
            jumps.append(start+r['r_addend']-off)
        require(len(jumps) == 33 and all(start <= a < start+798 for a in jumps), 'switch bounds')
        table = b''.join(struct.pack('<i', a-base) for a in jumps)
        require(elf.read(base, 132) == table != elf.read(base+4, 132), 'switch bytes')
        print('any_num table', hex(base), '33/33 EOF copy', hex(dest))
        return dict(base=base, entries=jumps, table=table.hex(), eof=dest)
    raise ValueError('missing numeric table')


def extract(deps):
    _, sibling, common = prior.object_body(deps)
    require(sibling == Path(prior.BIN).read_bytes(), 'transaction body')
    meta = json.loads((TX/'object.json').read_bytes())
    require(tx.stable(dict(relocations=common))['relocations'] ==
            tx.stable(meta)['relocations'], 'transaction relocations')
    shared = {(r['symbol'], r['type'], r['addend']): r['offset'] for r in common}
    name = one(s.name for obj in objects(deps)
               for s in obj.get_section_by_name('.symtab').iter_symbols()
               if prior.PAT in s.name and s['st_info']['type'] == 'STT_FUNC'
               and s['st_size'] == 1041 and s['st_value'] == 0)
    body, refs, fde, lsda = elf.function(deps, name)
    require(len(refs) == 36 and len(body) == 1041 and len(lsda) == 80, 'object sizes')
    # The CIE precedes the FDE by a different distance in different CGUs.
    eh = one(obj.get_section_by_name('.eh_frame').data() for obj in objects(deps)
             if obj.get_section_by_name('.text.'+name))
    pos = eh.index(fde)
    cie = tx.frame(eh, pos+4-word(fde, 4))
    require(cie.hex() == meta['cie'], 'transaction and number CIE')
    print('Object FDE', fde.hex())
    fde = fde[:4]+bytes(4)+fde[8:]
    eof, msg = error_data(deps, refs[0x1fb][0])
    visitor = one(r['symbol'] for r in common if r['symbol'].startswith(tx.CALLEE))
    edges, _, _ = elf.compare(deps, visitor, 0x1a17fb0, 5436)
    sites = [[0x1a17fb0+i for i, key in sorted(edges.items()) if key == refs[off]]
             for off in (0x1fb, 0x244)]
    require(list(map(len, sites)) == [7, 4], 'shared visitor references')
    fields = []
    for off, key in sorted(refs.items()):
        label, kind, add = key
        if off == 0x1fb:
            require((kind, add) == (2, -4) and label.startswith('anon.'), 'EOF symbol')
            label = 'anon.EOF'
        elif off == 0x244:
            require(kind == 9 and label.startswith('_ZN9rmp_serde6decode7any_num17h'), 'number')
        else:
            require(key in shared, 'different symbol, kind or addend')
        fields.append(dict(offset=off, symbol=label, type=kind, addend=add, tx_offset=shared.get(key)))
    return tx.stable(dict(dispatch=number_dispatch(deps, refs), visitor_fields=sites, body=body.hex(), cie=cie.hex(), fde=fde.hex(), lsda=lsda.hex(),
                          eof=eof.hex(), message=msg.hex(), relocations=fields))


def place(meta, windows):
    # Re-derive the shared bindings from the transaction probe, never from this body.
    _, peer = tx.compare(json.loads((TX/'object.json').read_bytes()), windows)
    by_offset = {r['offset']: int(r['destination'], 16) for r in peer['bindings']}
    dynamic, _ = tx.addresses(elf.data, elf.secs)
    msg, eof = bytes.fromhex(meta['message']), bytes.fromhex(meta['eof'])
    def destinations(sites):
        return {a+4+word(elf.read(a, 4), 0) for a in sites}
    data_sites, number_sites = meta['visitor_fields']
    record = one(destinations(data_sites))
    kind, string = dynamic[record]
    require(kind == 'relative' and elf.read(string, len(msg)) == msg
            and elf.read(record+8, 16) == eof[8:], 'EOF pointer, length and kind')
    other = meta['dispatch']['eof']
    kind, text = dynamic[other]
    require(other != record and kind == 'relative' and elf.read(text, len(msg)) == msg
            and elf.read(other+8, 16) == eof[8:], 'different numeric EOF copy')
    reader = windows['node115-rmp-json-w13-348e980']
    require('any_num' in reader['label'], 'unsigned reader')
    got = one(a for a, value in dynamic.items() if value == ('relative', reader['start']))
    require(destinations(number_sites) == {got}, 'sibling any_num')
    fields = meta['relocations']
    code = bytearray.fromhex(meta['body'])
    last = 0
    for f in fields:
        off = f['offset']
        require(last <= off <= len(code)-4 and code[off:off+4] == bytes(4)
                and f['addend'] == -4, 'displacement')
        dest = {0x1fb: record, 0x244: got}.get(off)
        if dest is None:
            dest = by_offset[f['tx_offset']]
        f['destination'] = hex(dest)
        struct.pack_into('<i', code, off, dest + f['addend'] - (START + off))
        last = off+4
    return bytes(code)


def compare(meta, placed):
    body = bytes.fromhex(meta['body'])
    n = len(body)
    target = elf.read(START, n)
    call = elf.read(0x2a23cc0, 5)
    require(call[0] == 0xe8 and 0x2a23cc5+word(call, 1) == START, 'caller')
    a = one(e['fde'] for e in elf.rows if e['start'] == START)
    fde = elf.read(a, 4 + word(elf.read(a, 4), 0))
    src = bytes.fromhex(meta['fde'])
    require(a+8+word(fde, 8) == START and word(fde, 12) == n and fde[16] == 4, 'extent')
    require(a+4-word(fde, 4) == 0x103d604 and
            fde[:4]+fde[12:17]+fde[21:] == src[:4]+src[12:17]+src[21:], 'CFI')
    ls = a+17+word(fde, 17)
    lsda = bytes.fromhex(meta['lsda'])
    require(elf.read(ls, 80) == lsda != elf.read(ls+1, 80), 'LSDA')
    mask = {i for f in meta['relocations'] for i in range(f['offset'], f['offset']+4)}
    diff = [i for i in range(n) if target[i] != body[i]]
    require(len(mask) == 144 and set(diff) <= mask and placed == target, 'placement')
    for f in meta['relocations']:
        bad = bytearray(placed)
        i = f['offset']
        struct.pack_into('<i', bad, i, word(bad, i)+1)
        require(bad != target, 'bad binding')
    for i in range(n):
        bad = bytearray(placed)
        bad[i] ^= 1
        require(bad != target, 'bit flip')
    require(elf.read(START-1, n) != placed != elf.read(START+1, n) and placed[:-1] != target,
            'extent controls')
    return dict(start=START, end=START+n, caller=call.hex(), fde=hex(a), lsda=hex(ls),
                before=n-len(diff), unmasked=n-len(mask), after=n, differences=diff,
                body_sha256=sha(body), placed_sha256=sha(placed), target_sha256=sha(target),
                compiler=meta)


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    b, c = path+'/bodies.bin', path+'/census.json'
    r = one(records)
    require(r['placed_sha256'] == r['target_sha256'] == bodies_sha, 'digest')
    row = dict(id=WINDOW_PREFIX, component='storage', target='node115', start=START,
               end=r['end'], label='ArchiveIndex block number by hash (0x2698b20)',
               target_body_sha256=bodies_sha, evidence=c, source_kind='first-party clean-room rebuild',
               boundary_basis='Complete FDE and Rust STT_FUNC, CFI and LSDA, 36 placed relocations',
               source=dict(path=b, encoding='binary', offset=0, length=1041, body_sha256=bodies_sha))
    return dict(windows=[row], evidence_sha256={b: bodies_sha, c: census_sha})


def register_storage():
    from register_census_delta import register
    index = ROOT/'research/byte-windows.json'
    shard = ROOT/'research/byte-windows/fp-storage.json'
    require(str(shard.relative_to(ROOT)) in json.loads(index.read_bytes())['shards'], 'shard')
    register(HERE)
    doc = json.loads(index.read_bytes())
    row = one(w for w in doc['windows'] if w['id'] == WINDOW_PREFIX)
    doc['windows'].remove(row)
    storage = json.loads(shard.read_bytes())
    storage['windows'].append(row)
    shard.write_text(json.dumps(storage, separators=(',', ':'), sort_keys=True)+'\n')
    index.write_text(json.dumps(doc, separators=(',', ':'), ensure_ascii=False, sort_keys=True)+'\n')


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('objects', type=Path)
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--register', action='store_true')
    args = ap.parse_args()
    meta = extract(args.objects)
    windows = {w['id']: w for w in prior.load_registry(ROOT)['windows'] if w['target'] == 'node115'}
    placed = place(meta, windows)
    result = compare(meta, placed)
    report = dict(target_sha256=SHA, records=[result])
    for name, data in [('census.json', (json.dumps(report, indent=2, sort_keys=True)+'\n').encode()),
                       ('bodies.bin', placed)]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, name)
    print('RE-009 #3910 node #115', SHA)
    print('0x2698b20..0x2698f31', result['before'], '-> 1041/1041, 897 outside relocations')
    print('FDE', result['fde'], 'LSDA', result['lsda'], '80/80, transaction 950/950')
    print('PASS 36 binding changes, 1041 bit flips, shifts, truncation and LSDA shift')
    if args.register:
        register_storage()
