"""RE-009 #3910. Place two consecutive tracker runs from their outside edges."""
import argparse
import json
from pathlib import Path
import struct
import sys

from capstone import CS_ARCH_X86, CS_MODE_64, Cs

sys.path.insert(0, 'tools')
from byte_progress import compare_data, digest, loads_evidence, require
from elf_index import unwind_index

HERE = Path(__file__).resolve().parent
NODE = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
EXPORT = '76acff4a2816aba2ca550de460fa20bc3c17df952fb9759188e1b36c0b1228db'
RAW = Path('research/work-items/RE-009-i3910-table-entry-count/rebuilt.bin')
# Neighboring functions, call sites in store code, compiler specialization lengths.
GROUPS = [
    (0x3704070, 0x3705490, [(0x3d49419, 1635), (0x3d48c8e, 1523), (0x3d49c0d, 1543)]),
    (0x51eb190, 0x51ec330, [(0x57c52b0, 1438), (0x57c4b9b, 1438)]),
]


def encode(doc):
    return (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode()


def word(data, k):
    return struct.unpack_from('<i', data, k)[0]


def extent(prefix):
    # Both encountered encodings use one-byte lengths. The filter list
    # after the type table contains only its zero terminator.
    require(prefix[0] == 255, 'LPStart')
    if prefix[1] == 255:
        require(prefix[2] == 1 and prefix[3] < 128, 'untyped table')
        end = 4+prefix[3]
    else:
        require(prefix[1] == 0x9b and prefix[2] < 128 and prefix[3] == 1, 'typed table')
        end = 3+prefix[2]+1
    return (end+3) & ~3


def sites(table, code):
    require(extent(table) == len(table) and table[1] == 0x9b and table[4] < 128, 'LSDA size')
    instructions = list(Cs(CS_ARCH_X86, CS_MODE_64).disasm_lite(code, 0))
    require(sum(op[1] for op in instructions) == len(code), 'compiler code decode')
    boundaries = {op[0] for op in instructions}
    k, stop = 5, 5+table[4]

    def uleb():
        nonlocal k
        val = 0
        for shift in range(0, 35, 7):
            require(k < stop, 'truncated call-site table')
            b = table[k]
            k += 1
            val |= (b & 127) << shift
            if b < 128:
                return val
        raise ValueError('oversized call-site operand')

    result, prev = [], 0
    while k < stop:
        start, length, landing, action = uleb(), uleb(), uleb(), uleb()
        require(start >= prev and length > 0 and start in boundaries and
                start+length in boundaries | {len(code)} and landing in boundaries
                and action in (0, 1) and (not action or landing != 0), 'LSDA boundaries')
        prev = start+length
        result.append([start, length, landing, action])
    require(prev == len(code) and any(row[-1] for row in result)
            and table[stop:stop+2] == b'\x7f\x00' and stop+2 <= 3+table[2]
            and not any(table[stop+2:]), 'action 1, filter -1, terminator and padding')
    return result


def link(raw, p, cie, fn, lsda):
    result = bytearray(raw)
    struct.pack_into('<I', result, 4, p+4-cie)
    struct.pack_into('<i', result, 8, fn-(p+8))
    struct.pack_into('<i', result, 17, lsda-(p+17))
    return bytes(result)


def predict(export, text, read, index, dynamic):
    def peer(start):
        p = index[start]
        data = read('.eh_frame', p, 21)
        require(p+8+word(data, 8) == start and data[16] == 4, 'peer PC and augmentation')
        return dict(pc=start, fde=p, size=word(data, 0)+4, cie=p+4-word(data, 4),
                    lsda=p+17+word(data, 17))

    slot, = [a for a, entry in dynamic.items() if entry == (8, 0x5cad7b0)]
    candidates, witnesses, offset = [], [], 0
    for before, after, calls in GROUPS:
        left, right = peer(before), peer(after)
        c = left['cie']
        require(c == right['cie'], 'neighbor CIE')
        p = left['fde']+left['size']
        l = right['lsda']-sum(len(export['records'][str(n)]['lsda'])//2 for _, n in calls)
        require(l == left['lsda']+extent(read('.gcc_except_table', left['lsda'], 4)),
                'left LSDA end')
        witnesses.append(dict(left=left, right=right, personality_slot=slot))
        for caller, n in calls:
            ins = read('.text', caller, 5)
            require(ins[0] == 0xe8, 'direct inbound call')
            fn = caller + 5 + word(ins, 1)
            obj = export['records'][str(n)]
            cie, fde, table = (bytes.fromhex(obj[k]) for k in ('cie', 'fde', 'lsda'))
            require(cie[9:14] == b'zPLR\x00' and cie[18:25] == b'\x9b'+bytes(4)+b'\x1b\x1b'
                    and cie[:19]+struct.pack('<i', slot-(c+19))+cie[23:] == read('.eh_frame', c, 32),
                    'disjoint shared CIE and personality')
            require(len(fde) == word(fde, 0)+4 and word(fde, 12) == n
                    and word(fde, 4) == obj['fde_offset']+4-obj['cie_offset']
                    and word(fde, 8) == 0 and fde[16:21] == b'\x04'+bytes(4), 'FDE inputs')
            code = text[offset:offset+n]
            require(digest(code) == obj['text_sha256'], 'compiler body order')
            linked = link(fde, p, c, fn, l)
            row = dict(caller=caller, function=fn, size=n, fde=p, lsda=l, cie=c,
                       sites=sites(table, code), raw_offset=offset)
            candidates.append((row, fde, linked, table))
            offset += n
            p += len(fde)
            l += len(table)
        require(p == right['fde'] and l == right['lsda'], 'right edges')
    require(offset == len(text) == 7577, 'whole carrier input')
    return candidates, witnesses


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--text', type=Path, default=RAW)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--sidecar', type=Path)
    args = parser.parse_args()
    raw = (HERE/'compiler.json').read_bytes()
    image = Path('artifacts/node/115/hl-node').read_bytes()
    text = args.text.read_bytes()
    require(digest(raw) == EXPORT and digest(image) == NODE, 'pinned compiler or target')
    export = loads_evidence(raw)
    require(digest(text) == export['raw_text_sha256'], 'unplaced text')
    sections, header = unwind_index(image)
    sec = {s['name']: s for s in sections}
    index = {h['start']: h['fde'] for h in header if h['section'] == '.text'}

    def read(name, a, n):
        s = sec[name]
        k = a-s['address']
        require(0 <= k <= s['size']-n and s['type'] != 8, 'file extent')
        i = s['offset']+k
        return image[i:i+n]

    inspected = []

    def disjoint(name, a, n):
        inspected.append([a, a+n])
        return read(name, a, n)

    rela = sec['.rela.dyn']
    dyn = {a: (info & 0xffffffff, add) for a, info, add in struct.iter_unpack(
        '<QQq', disjoint('.rela.dyn', rela['address'], rela['size']))}
    require(len(dyn)*24 == rela['size'], 'dynamic slot uniqueness')
    peers = {a: index[a] for left, right, _ in GROUPS for a in (left, right)}
    candidates, witnesses = predict(export, text, disjoint, peers, dyn)
    blob = b''.join(fde+lsda for _, _, fde, lsda in candidates)
    spans = sorted((r[k], r[k]+n) for r, _, fde, lsda in candidates
                   for k, n in [('function', r['size']), ('fde', len(fde)), ('lsda', len(lsda))])
    require(len(blob) == 860 and len(spans) == 15 and
            all(b <= c for (_, b), (c, _) in zip(spans, spans[1:])) and
            all(b <= i or j <= a for a, b in spans for i, j in inspected), 'disjoint predictions')
    print('Linux x86-64 #115', NODE)
    print('Predicted', len(blob), 'bytes before comparison', digest(blob))
    docs, rows, pos = [], [], 0
    base = 'research/work-items/'+HERE.name+'/'
    for r, original, fde, table in candidates:
        fn, p, l = r['function'], r['fde'], r['lsda']
        require(index[fn] == p, 'withheld header pointer')
        if r['size'] == 1438:
            other, = [v['lsda'] for v, _, _, _ in candidates if v['size'] == 1438 and v != r]
            require(link(original, p, r['cie'], fn, other) != fde, 'exchanged archive LSDA')
            r['rejected_archive_pointer'] = other
        else:
            ctl, = [x for x in export['controls'] if x['size'] == r['size']]
            wrong = link(bytes.fromhex(ctl['reversed_fde']), p, r['cie'], fn, l)
            require(wrong != fde and bytes.fromhex(ctl['reversed_lsda']) != table, 'order control')
            r['rejected_order_size'] = ctl['reversed_size']
        r['fields'] = [dict(offset=k, width=4, value=word(fde, k), destination=dest)
                       for k, dest in [(4, r['cie']), (8, fn), (17, l)]]
        for label, name, a, data, obj in [('FDE', '.eh_frame', p, fde, original),
                                          ('LSDA', '.gcc_except_table', l, table, table)]:
            n = len(data)
            target = read(name, a, n)
            require(not any(i in dyn for i in range(a-7, a+n)), 'unexpected dynamic field')
            check = compare_data(data, target, [], dyn, a)
            require(check['raw_equal'] and all(read(name, a+j, n) != data for j in (-1, 1)),
                    'raw mismatch or shifted match')
            try:
                compare_data(data, target, [], {a+8: (8, fn)}, a)
            except ValueError as exc:
                require('dynamic relocation' in str(exc), 'unexpected negative control result')
            else:
                raise ValueError('undeclared dynamic field accepted')
            trial = bytearray(data)
            for j in range(n):
                trial[j] ^= 1
                require(not compare_data(trial, target, [], dyn, a)['raw_equal'], 'mutation accepted')
                trial[j] ^= 1
            delta = [i for i, (x, y) in enumerate(zip(obj, target, strict=True)) if x != y]
            r[label] = dict(offset=pos, object_differences=delta, placed=check, sha256=digest(data),
                            rejected_shifts=2, rejected_mutations=n, dynamic_fields=[],
                            rejected_unrecorded_dynamic_offset=8)
            rows.append(dict(id=f'node115-storage-tracker-data-{a:x}', component='storage',
                             target='node115', section=name, address=a, size=n,
                             label=f'{label} for storage row tracker {fn:#x}',
                             source_kind='Rust 1.95.0 object records placed from adjacent frames and calls',
                             boundary_basis='Whole compiler unwind record with both ends of its run checked',
                             target_body_sha256=digest(target), evidence=base+'records.json',
                             relocations=None, source=dict(path=base+'data.bin', encoding='binary',
                                 offset=pos, length=n, body_sha256=digest(data))))
            print(hex(fn), label, hex(a), 'object', n-len(delta), 'placed', n, 'dynamic 0',
                  'rejected 1 dynamic field, 2 shifts and', n, 'mutations')
            pos += n
        docs.append(r)
    require(pos == 860 and sum(len(r['sites']) for r in docs) == 67, 'denominator')
    report = encode(dict(node_sha256=NODE, compiler_sha256=EXPORT, data_sha256=digest(blob),
                         outside_reads=inspected, witnesses=witnesses, records=docs))
    files = {'data.bin': blob, 'records.json': report}
    for k, payload in files.items():
        if args.write:
            (HERE/k).write_bytes(payload)
        require((HERE/k).read_bytes() == payload, 'stale '+k)
    if args.sidecar:
        args.sidecar.write_bytes(encode(dict(windows=[], data_windows=rows,
            evidence_sha256={base+k: digest(v) for k, v in files.items()})))


if __name__ == '__main__':
    main()
