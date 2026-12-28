"""RE-001 #3929. Resolve twelve argument methods of the action error Display."""
import csv
import json
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from inventory import check, own, sha
from pair.verify import section, symbols, refs, name, record, data, dest, u32, compare
import action_wire_error_display_115 as display

# Each row identifies one Rust entry, its complete target and each observed
# relocation in offset order. GOT entries name both slot and RELATIVE addend.
WRITE = (9, '4core3fmt5write', 0x64df6f0, 0x1680500)
FORMAT = (2, '', 0x43b857, bytes.fromhex('c000'))
FUNCTIONS = {
    'stamp': (0x3d526f0, (9, 'NaiveDate$', 0x64e1158, 0x1628bc0),
              (9, 'NaiveTime$', 0x64e1160, 0x162a760)),
    'borrow': (0x41c68e0, (2, '', 0x7c6728, b'Internal error'),
               (9, 'inner..Lending', 0x64ea670, 0x41c8ab0)),
    'cancel': (0x41c6930, (2, '', 0x7c6c0d, b'Order not eligible for fast cancel.'),
               (2, '', 0x7c6bd9, b'Order was never placed, already canceled, or filled.')),
    'address': (0x4228d20, (9, 'inner..Account', 0x64e0ae0, 0x150d0c0), FORMAT, WRITE),
    'market': (0x4228d60, (2, 'probe..Label', 0x41d5360, None), FORMAT, WRITE),
    'vault': (0x4228da0, (9, 'primitive_types..H160', 0x64e0b78, 0x5bb78a0), FORMAT, WRITE),
    'leverage': (0x4228de0, (2, 'probe..Digits', 0x4304280, None), FORMAT, WRITE),
    'rate': (0x44dbe80, (9, '5floatdNt', 0x64e0a78, 0x1688740), FORMAT, WRITE),
    'quantity': (0x44dbf30, (9, '3impyNt', 0x64e0a98, 0x1689420), FORMAT, WRITE),
    'count': (0x46dd5e0, (9, '3impmNt', 0x64e0270, 0x1688a20), FORMAT, WRITE),
    'pause': (0x46dd780, (2, '', 0x7de66a, b'during extreme L1 congestion'),
              (2, '', 0x7de649, b'immediately after network upgrade')),
    'scale': (0x46dd7b0, (4, 'decimal_common_shortestd', 0x167c040, None),
              (4, 'decimal_common_exactd', 0x167bc20, None)),
}


def unwind(obj, code, im, fde):
    eh = obj.get_section_by_name('.eh_frame')
    rel, = [r for r, s in refs(obj, eh) if section(obj, s).name == code.name]
    check(rel['r_info_type'] == 2 and rel['r_addend'] == 0, 'frame reference')
    start = rel['r_offset'] - 8
    raw = eh.data()
    src = record(raw, start)
    cie = record(raw, start+4-u32(src, 4))
    target = record(im.data, im.offset(fde['fde']))
    check(cie == record(im.data, im.offset(fde['cie'])) and
          src[:4]+src[12:] == target[:4]+target[12:] and
          u32(src, 12) == code.data_size, ('CFI', hex(fde['start']), src.hex(), target.hex()))
    return dict(cie_va=hex(fde['cie']), fde_va=hex(fde['fde']), cie=cie.hex(),
                source=src.hex(), target=target.hex())


def measure(folder, im, fdes, uses):
    objects = {n: ELFFile.load_from_path(str(folder/(n+'.o'))) for n in ['direct', 'thin']}
    records = []
    for label, (a, *expected) in FUNCTIONS.items():
        mode = 'thin' if label in ('stamp', 'borrow', 'cancel', 'scale') else 'direct'
        obj = objects[mode]
        fn, = symbols(obj).get_symbol_by_name(label)
        code = section(obj, fn)
        raw = code.data()
        end = fdes[a]['end']
        check(fn['st_info']['type'] == 'STT_FUNC' and fn['st_value'] == 0 and
              len(raw) == fn['st_size'] == end-a and uses[a], label)
        pos = im.offset(a)
        body = im.data[pos:pos+len(raw)]
        reloc, bindings = [], []
        for (r, s), (kind, pattern, va, value) in zip(refs(obj, code), expected, strict=True):
            i = r['r_offset']
            sym = name(obj, s)
            check(r['r_info_type'] == kind and r['r_addend'] == -4 and pattern in sym and
                  raw[i:i+4] == bytes(4) and dest(body, a, i) == va, (label, sym, i))
            reloc.append(dict(offset=i, width=4, type=kind, addend=-4, symbol=sym))
            binding = dict(offset=i, destination=hex(va))
            if isinstance(value, bytes):
                p = im.offset(va)
                check(data(obj, s)[:len(value)] == value == im.data[p:p+len(value)], (label, i))
                binding['literal_hex'] = value.hex()
            else:
                target = im.relative[va] if kind == 9 else va
                check(target in fdes and (value is None or value == target), label)
                binding['callee'] = hex(target)
                binding['end'] = hex(fdes[target]['end'])
            bindings.append(binding)
        result = compare(raw, body, reloc)
        check(result['relocation_qualified'], (label, result))
        mask = {i for r in reloc for i in range(r['offset'], r['offset']+4)}
        for i in range(len(body)):
            bad = bytearray(body)
            bad[i] ^= 1
            survived = compare(raw, bad, reloc)['relocation_qualified']
            check(survived == (i in mask), label)
            if survived:
                check(any(dest(bad, a, b['offset']) != int(b['destination'], 16)
                          for b in bindings), 'masked corruption')
        check(not compare(raw, body, reloc[1:])['relocation_qualified'], 'removed relocation')
        records.append(dict(symbol=label, build=mode, start=a, end=end, arguments=uses[a],
                            source_hex=raw.hex(), target_hex=body.hex(), relocations=reloc,
                            bindings=bindings, unwind=unwind(obj, code, im, fdes[a]), **result))
    return records


EXPECTED_OFFLINE_LOG_EXACT = ['a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 ca3b7dcaccf0e4a30b0794e0d9ec7fb7fa27d8f491725ae86727257c69160263', '0x3d526f0 stamp 1 uses 67 / 75 raw 67 unmasked, CFI matched', '0x41c68e0 borrow 1 uses 31 / 39 raw 31 unmasked, CFI matched', '0x41c6930 cancel 1 uses 50 / 58 raw 50 unmasked, CFI matched', '0x4228d20 address 8 uses 42 / 54 raw 42 unmasked, CFI matched', '0x4228d60 market 1 uses 42 / 54 raw 42 unmasked, CFI matched', '0x4228da0 vault 4 uses 42 / 54 raw 42 unmasked, CFI matched', '0x4228de0 leverage 1 uses 43 / 54 raw 42 unmasked, CFI matched', '0x44dbe80 rate 11 uses 44 / 54 raw 42 unmasked, CFI matched', '0x44dbf30 quantity 5 uses 44 / 54 raw 42 unmasked, CFI matched', '0x46dd5e0 count 4 uses 42 / 54 raw 42 unmasked, CFI matched', '0x46dd780 pause 2 uses 39 / 47 raw 39 unmasked, CFI matched', '0x46dd7b0 scale 4 uses 47 / 55 raw 47 unmasked, CFI matched', "totals {'bytes': 652, 'raw_equal_bytes': 533, 'equal_non_relocation_bytes': 528}", 'remaining 0x2755900 0x2755c50 0x28c1180 0x28c66b0 0x2912e50 0x29aabd0 0x59230d0 0x5923510']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    im = own.Image(own.TARGET.read_bytes())
    fdes = {r['start']: r for r in own.fde_extents(im.data)[1] if r['section'] == '.text'}
    check(fdes[display.ENTRY]['end'] == 0x46f312f, 'Display extent')
    with (HERE.parent/'expanded/members.tsv').open() as stream:
        opened = {int(r['start'], 16): int(r['end'], 16)
                  for r in csv.DictReader(stream, delimiter='\t') if
                  r['component'] == 'action-wire' and r['registry'] == r['packet'] == '-'}
    uses = {a: [] for a, *_ in FUNCTIONS.values()}
    check(len(uses) == 12 and len(opened) == 20 and
          all(opened[a] == fdes[a]['end'] for a in uses), 'inventory')
    arms = display.build_model(display.Image(im.data))
    check(len(arms) == 418, 'switch')
    for tag, pc, kind, text, args in arms:
        if kind != 'T':
            continue
        for index, (a, (source, offset)) in enumerate(args):
            if a in uses:
                check(source == 'sp', 'reference')
                uses[a].append(dict(tag=tag, arm=hex(pc), template=hex(text),
                                    argument=index, payload_offset=offset))
    folder = Path(sys.argv[1])
    rows = measure(folder/'first', im, fdes, uses)
    check(rows == measure(folder/'second', im, fdes, uses), 'repeat')
    # Cross-compare all seven same-length shims. A shape can accept a
    # different function even when the compiled relocation type agrees.
    matrix = {}
    for r in rows:
        if r['bytes'] != 54:
            continue
        hits = []
        for t in rows:
            if t['bytes'] != 54:
                continue
            body = bytes.fromhex(t['target_hex'])
            if compare(bytes.fromhex(r['source_hex']), body, r['relocations'])['relocation_qualified']:
                hits.append(t['symbol'])
                check((dest(body, t['start'], 15) == int(r['bindings'][0]['destination'], 16))
                      == (t is r), 'destination collision')
        matrix[r['symbol']] = hits
    check(sorted(map(len, matrix.values())) == [2, 2, 5, 5, 5, 5, 5], 'control')
    doc = dict(sha256=own.SHA, caller=hex(display.ENTRY), records=rows, mask_hits=matrix,
               remaining=[hex(a) for a in sorted(opened.keys()-uses.keys())])
    out = HERE/'comparison.json'
    raw = json.dumps(doc, indent=2)+'\n'
    if '--write' in sys.argv:
        out.write_text(raw)
    check(raw == out.read_text(), 'snapshot')
    print(own.SHA, sha(raw.encode()))
    for r in rows:
        print(hex(r['start']), r['symbol'], len(r['arguments']), 'uses', r['raw_equal_bytes'],
              '/', r['bytes'], 'raw', r['equal_non_relocation_bytes'], 'unmasked, CFI matched')
    print('totals', {k: sum(r[k] for r in rows) for k in
                     ('bytes', 'raw_equal_bytes', 'equal_non_relocation_bytes')})
    print('remaining', *doc['remaining'])


if __name__ == '__main__':
    main()
