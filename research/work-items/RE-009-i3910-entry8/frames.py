"""RE-009 #3910. Independently place archive entry exception metadata from neighboring frames."""
import argparse
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, 'research/work-items/RE-009-i3910-tracker-data')
from check import NODE, compare_data, digest, encode, extent, link, require, sites, unwind_index, word

HERE = Path(__file__).resolve().parent
BASE = 'research/work-items/RE-009-i3910-entry8/'
LEFT, RIGHT = 0x51eaff0, 0x51eb7f0
CALL = 0x5828b02


def predict(compiler, code, read, peers, slot):
    """Use only two outside header rows. Do not accept an address for the tracker entry."""
    def neighbor(pc):
        address = peers[pc]
        data = read('.eh_frame', address, 21)
        require(address+8+word(data, 8) == pc and data[16] == 4, 'neighbor')
        return dict(pc=pc, fde=address, size=4+word(data, 0),
                    cie=address+4-word(data, 4), lsda=address+17+word(data, 17))

    left, right = neighbor(LEFT), neighbor(RIGHT)
    call = read('.text', CALL, 5)
    require(call[0] == 0xe8, 'outside E8')
    start = CALL+5+word(call, 1)
    raw, table, cie = compiler
    require(word(raw, 0)+4 == len(raw) and word(raw, 12) == len(code) and
            not any(raw[8:12]) and raw[16:21] == b'\x04'+bytes(4), 'object frame')
    c = left['cie']
    p = left['fde']+left['size']
    l = left['lsda']+extent(read('.gcc_except_table', left['lsda'], 4))
    require(c == right['cie'] and p+len(raw) == right['fde'] and
            l+len(table) == right['lsda'], 'both adjacent edges')
    require(cie[18:25] == b'\x9b'+bytes(4)+b'\x1b\x1b' and
            cie[:19]+struct.pack('<i', slot-c-19)+cie[23:] == read('.eh_frame', c, len(cie)),
            'outside shared CIE')
    return link(raw, p, c, start, l), dict(function=start, fde=p, lsda=l, cie=c,
                                        caller=CALL, personality_slot=slot, left=left, right=right,
                                        sites=sites(table, code))


def main():
    cli = argparse.ArgumentParser(allow_abbrev=False, description=__doc__)
    cli.add_argument('--write', action='store_true')
    cli.add_argument('--sidecar', type=Path)
    args = cli.parse_args()
    inputs = json.loads((HERE/'records.json').read_bytes())
    image = Path('artifacts/node/115/hl-node').read_bytes()
    code = (HERE/'primary.bin').read_bytes()
    require(digest(image) == inputs['target_sha256'] == NODE and
            digest(code) == inputs['object_sha256'], 'input digests')
    # The object exports of match.py come from the unlinked FDE, LSDA and CIE.
    raw, table, cie = [bytes.fromhex(inputs['metadata'][k]) for k in
                       ('fde_object', 'lsda_hex', 'cie_object')]
    sections, header = unwind_index(image)
    sec = {s['name']: s for s in sections}
    index = {h['start']: h['fde'] for h in header if h['section'] == '.text'}

    def read(name, a, n):
        section = sec[name]
        k = a-section['address']
        require(0 <= k <= section['size']-n and section['type'] != 8, 'file extent')
        i = section['offset']+k
        return image[i:i+n]

    inspected = []

    def outside(name, a, n):
        inspected.append([a, a+n])
        return read(name, a, n)

    rel = sec['.rela.dyn']
    dyn = {a: (tag & 0xffffffff, add) for a, tag, add in struct.iter_unpack(
        '<QQq', outside('.rela.dyn', rel['address'], rel['size']))}
    require(len(dyn)*24 == rel['size'], 'unique relocation addresses')
    slot, = [a for a, binding in dyn.items() if binding == (8, 0x5cad7b0)]
    fde, result = predict((raw, table, cie), code, outside, {x: index[x] for x in (LEFT, RIGHT)}, slot)
    start, p, l = (result[k] for k in ('function', 'fde', 'lsda'))
    spans = [(p, p+len(fde)), (l, l+len(table)), (start, start+len(code))]
    require(all(b <= i or j <= a for a, b in spans for i, j in inspected), 'outside inputs')
    require(index[start] == p and start == inputs['start'] and
            len(result['sites']) == 11 and len(fde) == 84 and len(table) == 76, 'comparison')
    require(link(raw, p, result['cie'], start, result['right']['lsda']) != fde, 'sibling LSDA')
    result['fields'] = [dict(offset=k, destination=a, value=word(fde, k))
                        for k, a in [(4, result['cie']), (8, start), (17, l)]]
    result.update(outside_reads=inspected, code_sha256=digest(code), target_sha256=NODE,
                  compiler_sha256=digest(raw+table), data_sha256=digest(fde+table))
    rows = []
    for label, section, addr, offset, compiled, placed in [
            ('FDE', '.eh_frame', p, 0, raw, fde),
            ('LSDA', '.gcc_except_table', l, len(fde), table, table)]:
        n = len(placed)
        actual = read(section, addr, n)
        require(not any(i in dyn for i in range(addr-7, addr+n)), 'unexpected dynamic field')
        checked = compare_data(placed, actual, [], dyn, addr)
        require(checked['raw_equal'] and all(read(section, addr+i, n) != placed for i in (-1, 1)),
                'stale or shifted record')
        try:
            compare_data(placed, actual, [], {addr+8: (8, start)}, addr)
        except ValueError as err:
            require('dynamic relocation' in str(err), 'unexpected control error')
        else:
            raise ValueError('accepted undeclared dynamic address')
        trial = bytearray(placed)
        for k in range(n):
            trial[k] ^= 1
            require(not compare_data(trial, actual, [], dyn, addr)['raw_equal'], 'accepted flip')
            trial[k] ^= 1
        differences = [k for k in range(n) if compiled[k] != actual[k]]
        result[label] = dict(object_differences=differences, comparison=checked, offset=offset,
                             sha256=digest(placed), rejected_shifts=2, rejected_flips=n,
                             rejected_injected_dynamic=8)
        rows.append(dict(id=f'node115-storage-tracker-data-{addr:x}', component='storage',
                         target='node115', section=section, address=addr, size=n,
                         label=f'{label} for storage row tracker {start:#x}',
                         source_kind='Rust 1.95.0 object unwind records placed from adjacent frames and caller',
                         boundary_basis='Whole compiler record checked against both ends of its run',
                         target_body_sha256=digest(actual), evidence=BASE+'frames.json',
                         relocations=None, source=dict(path=BASE+'frames.bin', encoding='binary',
                             offset=offset, length=n, body_sha256=digest(placed))))
        print(label, hex(addr), 'object', n-len(differences), 'placed', n,
              'rejected shifts 2, undeclared dynamic slot 1 and byte flips', n)
    files = {'frames.json': encode(result), 'frames.bin': fde+table}
    for name, payload in files.items():
        if args.write:
            (HERE/name).write_bytes(payload)
        require((HERE/name).read_bytes() == payload, 'stale '+name)
    if args.sidecar:
        args.sidecar.write_bytes(encode(dict(windows=[], data_windows=rows,
            evidence_sha256={BASE+k: digest(v) for k, v in files.items()})))
    print('checked', len(result['sites']), 'call sites, held-out header and neighboring table control')


if __name__ == '__main__':
    main()
