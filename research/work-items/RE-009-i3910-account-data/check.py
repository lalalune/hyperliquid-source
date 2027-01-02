"""Place seven compiler sections between disjoint records, then compare the data."""
import argparse
import json
from pathlib import Path
import struct
import sys

import capstone as cs

sys.path.insert(0, str(Path('tools').resolve()))
from byte_progress import compare_data, digest, require
from elf_index import unwind_index

HERE = Path(__file__).resolve().parent
COMPILER = HERE.parent/'RE-009-i3910-account-link/compiler.json'
NODE = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SOURCE = '4f7edbbb61a69b0cb54402cd0e0b71631f3247bf151952cb0eedb8382e997cf5'
ROOTS = {'body': 0x3262b90, 'pin': 0x3d5e960, 'contract': 0x3046600}
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def encoded(data):
    return (json.dumps(data, indent=1, sort_keys=True)+'\n').encode()


def word(data, offset):
    return struct.unpack_from('<i', data, offset)[0]


def instructions(data, start):
    ins = list(MD.disasm(data, start))
    require(sum(i.size for i in ins) == len(data), 'partial decode')
    return ins


def predict(objects, header, read):
    fdes = {row['start']: row['fde'] for row in header if row['section'] == '.text'}
    ordered = sorted((p, a) for a, p in fdes.items())
    left = {}
    right = {}
    for i, (p, a) in enumerate(ordered):
        if a in ROOTS.values():
            left[a], right[a] = ordered[i-1], ordered[i+1]

    def peer(pair):
        p, a = pair
        require(a not in ROOTS.values(), 'hidden peer')
        prefix = read('.eh_frame', p, 21)
        require(p+8+word(prefix, 8) == a and prefix[16] == 4, 'peer PC or augmentation')
        return dict(fde=p, start=a, size=word(prefix, 12), extent=4+word(prefix, 0),
                    cie=p+4-word(prefix, 4), lsda=p+17+word(prefix, 17))

    out = []
    for key, a in ROOTS.items():
        obj = objects[key]
        p = fdes[a]
        prior, following = peer(left[a]), peer(right[a])
        cie, fde, lsda = [bytes.fromhex(obj[k]) for k in ('cie', 'fde', 'lsda')]
        c = prior['cie']
        require(c == following['cie'] and cie[9:14] == b'zPLR\x00' and cie[23:25] == b'\x1b\x1b',
                'shared CIE or sdata4 format')
        shared = read('.eh_frame', c, len(cie))
        require(cie[:19]+cie[23:] == shared[:19]+shared[23:], 'CIE beyond personality field')
        require(prior['fde']+prior['extent'] == p and p+len(fde) == following['fde']
                and len(fde) == word(fde, 0)+4 and fde[16:21] == b'\x04'+bytes(4)
                and word(fde, 12)*2 == len(obj['raw']), 'complete FDE')
        loc = following['lsda']-len(lsda)
        require(prior['lsda'] < loc and loc % 4 == 0, 'LSDA order')
        linked = bytearray(fde)
        struct.pack_into('<I', linked, 4, p+4-c)
        struct.pack_into('<i', linked, 8, a-(p+8))
        struct.pack_into('<i', linked, 17, loc-(p+17))
        witness = dict(prior=prior, following=following)
        out.extend([(key, '.eh_frame', p, bytes(linked), witness),
                    (key, '.gcc_except_table', loc, lsda, witness)])

    a = ROOTS['body']
    def dispatch(pair):
        neighbor = peer(pair)
        start = neighbor['start']
        ins = instructions(read('.text', start, neighbor['size']), start)
        tables = []
        for j, op in enumerate(ins[:-3]):
            if op.mnemonic != 'lea' or op.operands[1].mem.base != cs.x86.X86_REG_RIP:
                continue
            load, add, jump = ins[j+1:j+4]
            if [x.mnemonic for x in (load, add, jump)] != ['movsxd', 'add', 'jmp']:
                continue
            require(load.operands[1].mem.scale == 4 and load.operands[1].mem.base ==
                    op.operands[0].reg == add.operands[1].reg and
                    load.operands[0].reg == add.operands[0].reg == jump.operands[0].reg,
                    'signed jump table')
            tables.append((op.address+op.size+op.disp, j))
        (first, _), (second, j) = tables[:2]
        bound, branch = ins[j-2:j]
        require(second-first == 900 and bound.mnemonic == 'cmp' and branch.mnemonic == 'ja'
                and bound.operands[1].imm == 17, 'neighbor bounds')
        return dict(function=start, first=first, second=second, count=bound.operands[1].imm+1,
                    load=ins[j].address)

    before, after = dispatch(left[a]), dispatch(right[a])
    start = before['second']+4*before['count']
    obj = objects['body']
    (symbol, table), = [(k, v) for k, v in obj['values'].items() if 'addends' in v]
    deltas = table['addends']
    groups = sorted(x+4 for _, kind, x, name in obj['fields'] if name == symbol and kind == 2)
    require(groups == [0, 900, 972, 1872, 1908] and len(deltas) == 481
            and start+4*len(deltas) == after['first'], 'switch gap')
    boundaries = {i.address for i in instructions(bytes.fromhex(obj['raw']), a)}
    raw = bytearray()
    for j, addend in enumerate(deltas):
        base = max(x for x in groups if x <= 4*j)
        delta = a+addend-(start+4*j)
        require(start+base+delta in boundaries, ('instruction target', j))
        raw.extend(struct.pack('<i', delta))
    out.append(('body', '.rodata', start, bytes(raw), dict(before=before, after=after,
                                                            bases=groups, cells=len(deltas))))
    return out


def main():
    ap = argparse.ArgumentParser(allow_abbrev=False, description=__doc__)
    ap.add_argument('--compiler', type=Path, default=COMPILER)
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--sidecar', type=Path, help='export data rows for registration')
    args = ap.parse_args()
    source = args.compiler.read_bytes()
    image = Path('artifacts/node/115/hl-node').read_bytes()
    require(digest(source) == SOURCE and digest(image) == NODE, 'input SHA-256')
    secs, header = unwind_index(image)
    sec = {s['name']: s for s in secs}
    def read(name, a, n):
        s = sec[name]
        i = a-s['address']
        require(0 <= i <= s['size']-n and s['type'] != 8, 'file-backed span')
        p = s['offset']+i
        return image[p:p+n]
    inspected = []
    def disjoint(name, a, n):
        inspected.append((a, a+n))
        return read(name, a, n)
    objects = json.loads(source)
    items = predict(objects, header, disjoint)
    spans = sorted([(a, a+len(data)) for _, _, a, data, _ in items] +
                   [(a, a+len(objects[key]['raw'])//2) for key, a in ROOTS.items()])
    require(all(j <= k for (_, j), (k, _) in zip(spans, spans[1:])), 'overlap')
    require(not any(i < hi and lo < j for i, j in inspected for lo, hi in spans),
            'placement used a withheld interval')
    compiled = b''.join(item[3] for item in items)
    require(len(items) == 7 and len(compiled) == 2268, 'denominator')
    print('Linux x86-64 #115', NODE, 'compiler', SOURCE)
    print('Predicted', len(items), 'ranges', len(compiled), 'bytes SHA-256', digest(compiled), flush=True)
    section = sec['.rela.dyn']
    dyn = {addr: (info & 0xffffffff, val) for addr, info, val in struct.iter_unpack(
        '<QQq', read('.rela.dyn', section['address'], section['size']))}
    records = []
    rows = []
    path = 'research/work-items/'+HERE.name+'/'
    offset = 0
    for key, name, a, data, witness in items:
        label = {'.rodata': '481 switch cells', '.eh_frame': 'FDE', '.gcc_except_table': 'LSDA'}[name]
        n = len(data)
        actual = read(name, a, n)
        result = compare_data(data, actual, [], dyn, a)
        require(result['raw_equal'] and all(read(name, a+j, n) != data for j in (-1, 1)), 'raw or shift')
        trial = bytearray(data)
        for j in range(n):
            trial[j] ^= 1
            require(trial != actual, 'mutation')
            trial[j] ^= 1
        print(key, label, hex(a), n, digest(data), 'rejected shifts 2 mutations', n)
        records.append(dict(name=label, function=hex(ROOTS[key]), section=name, address=hex(a),
                            offset=offset, sha256=digest(data), comparison=result, witness=witness,
                            rejected_shifts=2, rejected_mutations=n))
        rows.append(dict(id=f'node115-storage-account-data-{a:x}', target='node115',
                         component='storage', dependency='vendored-crates', section=name,
                         address=a, size=n, label=f'{label} for {ROOTS[key]:#x}',
                         source_kind='Rust 1.95.0 object data placed from neighboring FDEs and dispatchers',
                         boundary_basis='Entire compiler record with disjoint layout checks',
                         evidence=path+'records.json', target_body_sha256=digest(actual), relocations=None,
                         source=dict(path=path+'data.bin', encoding='binary', offset=offset,
                                     length=n, body_sha256=digest(data))))
        offset += n
    record = encoded(dict(node_sha256=NODE, compiler_sha256=SOURCE, data_sha256=digest(compiled),
                          disjoint_reads=inspected, records=records))
    files = {'data.bin': compiled, 'records.json': record}
    for name, payload in files.items():
        if args.write:
            (HERE/name).write_bytes(payload)
        require((HERE/name).read_bytes() == payload, 'stale '+name)
    if args.sidecar:
        args.sidecar.write_bytes(encoded(dict(windows=[], data_windows=rows,
            evidence_sha256={path+k: digest(v) for k, v in files.items()})))


if __name__ == '__main__':
    main()
