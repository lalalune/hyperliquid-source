#!/usr/bin/env python3
"""RE-006 #3915. Rebuild the lifecycle object twice and compare its unwind records."""
import hashlib
import json
import mmap
import os
from pathlib import Path
import struct
import sys
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / 'work/i3915-pair-b'
LIFE = HERE.parent / 'RE-006-node115-orderbook-p03-lifecycle'
BULK = HERE.parent / 'RE-002-node115-unwind-comparison'
sys.path[:0] = [str(LIFE), str(ROOT / 'tools')]
import census
from unwind_compare_115 import Image, Object, differences, require

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TARGET = ROOT / 'artifacts/node/115/hl-node'
# Layout inputs, keyed by the original orderbook entry. Distinguish identical tables.
TABLES = {0x58e0280: 0x3d68d4, 0x58e06e0: 0x3d68ec, 0x58e0b40: 0x3d6904,
          0x58e0fa0: 0x3d691c, 0x58e5b60: 0x3d6bf4, 0x58e6260: 0x3d6c10}
PERSONALITY, SLOT = 0x5cad7b0, 0x64efa28
FREE, RESUME = 0x64df4a0, 0x63f0a50


def sha(data):
    return hashlib.sha256(data).hexdigest()


def baseline():
    old = json.loads((LIFE / 'windows.json').read_bytes())
    registry = json.loads((ROOT / 'research/byte-windows/fp-orderbook-p03.json').read_bytes())
    rows = [w for w in registry['windows'] if w['id'].startswith(old['window_prefix'])]
    starts = {w['start'] for w in rows}
    require(rows == old['windows'] and len(rows) == len(starts) == 20 and
            all((w['target'], w['component']) == ('node115', 'orderbook') for w in rows), 'registry')
    require(old['target']['sha256'] == SHA and sha((LIFE / 'book.rs').read_bytes()) ==
            old['source_sha256'], 'reconstruction inputs')
    with (BULK / 'open.tsv').open() as src:
        row, = [line.split() for line in src if line.startswith(LIFE.name + '\t')]
    require(row[1:5] == ['not-built', '20', '1616', '138'] and
            {int(x, 16) for x in row[5:]} == starts, 'open ledger')
    with (BULK / 'results.tsv').open() as src:
        next(src)
        require(all(int(line.split('\t', 1)[0], 16) not in starts for line in src), 'already in bulk results')
    return old


def build():
    with tempfile.TemporaryDirectory(dir=WORK) as tmp:
        compiled = census.build(tmp)
        matches = []
        for path in sorted(Path(tmp).glob('main.book.*.rcgu.o')):
            obj = Object(path.read_bytes())
            if any('cancel_t58e0280' in name for names, *_ in obj.functions() for name in names):
                matches.append(obj)
        obj, = matches
        return compiled, obj


def at(im, section, va, length):
    offset = im._offset(section, va)
    im._offset(section, va + length - 1)
    return im.data[offset:offset + length]


def dynamic(im):
    """Follow the two RELATIVE words and the PLT jump through real dynamic records."""
    result = {}
    # Raw-equal catalogue anchors node115-std-5cad7b0 and node115-native-w3-tls-0320.
    for start, size, digest in [
            (PERSONALITY, 1439, 'fc2600274388c9ee5a7c1aec72fae9aebbb6dffb18ee91059e8b3679ec92d677'),
            (0x635de30, 165, '714fc5cdd28a2587427c9dac8a25685ec09695a3a21bc9af0eb09b29ae503f61')]:
        require(im.fdes[start]['end'] == start+size and sha(im.body(start, size)) == digest, 'helper FDE')
    for section, addr, dest in [('.data', SLOT, PERSONALITY), ('.got', FREE, 0x635de30)]:
        s = im.secs['.rela.dyn']
        raw = at(im, '.rela.dyn', s['address'], s['size'])
        entry, = [r for r in struct.iter_unpack('<QQq', raw) if r[0] == addr]
        require(entry == (addr, 8, dest) and dest in im.fdes and
                at(im, section, addr, 8) == bytes(8), 'dynamic referent')
        result[hex(addr)] = [struct.pack('<QQq', *entry).hex(), hex(dest)]
    jump = at(im, '.plt', RESUME, 6)
    require(jump[:2] == b'\xff\x25', 'PLT jump')
    slot = RESUME + 6 + struct.unpack_from('<i', jump, 2)[0]
    s = im.secs['.rela.plt']
    raw = at(im, '.rela.plt', s['address'], s['size'])
    entry, = [r for r in struct.iter_unpack('<QQq', raw) if r[0] == slot]
    name = list(im._symtab('.dynsym', '.dynstr'))[entry[1] >> 32][0]
    require(slot == 0x64ee178 and entry[1] & 0xffffffff == 7 and entry[2] == 0
            and name == '_Unwind_Resume', 'resume import')
    result[hex(RESUME)] = [jump.hex(), hex(slot), struct.pack('<QQq', *entry).hex(), name]
    return result


def unwind(im, obj, sec, va, tables=TABLES):
    src, dst = obj.frame(sec, 0), im.frame(va)
    require(not differences(src, dst), 'decoded unwind mismatch')
    frame, start, end, (cie, _), base = obj._sites[sec, 0]
    raw = obj.section(frame)[start:end]
    rel = obj.relocations(frame)
    f, c, t = dst['fde'], dst['cie_va'], tables.get(va)
    require(dst['lsda_va'] == t and c == (0x103d604 if t else 0xca6ed8), 'table or CIE address')
    require({p-start for p in rel if start <= p < end} == ({8, 17} if t else {8})
            and obj.place(rel[start+8]) == (sec, 0), 'FDE relocations')
    require({p-base for p in rel if base <= p < base+len(cie)} == ({19} if t else set()),
            'CIE relocations')
    require(raw[8:12] == bytes(4) and (not t or raw[17:21] == cie[19:23] == bytes(4)),
            'nonzero PC32 input')
    placed, common = bytearray(raw), bytearray(cie)
    struct.pack_into('<Ii', placed, 4, f+4-c, va-(f+8))
    out = dict(fde=hex(f), object_offset=start, object_fde=raw.hex(), cie=hex(c),
               target_fde=im._record_bytes(f).hex())
    if t:
        kind, sym, add = rel[base+19]
        _, _, ref, off, size = obj.syms[sym]
        require((kind, add, obj.symbol(sym), off, size) == (2, 0, 'DW.ref.rust_eh_personality', 0, 8)
                and obj.section(ref) == bytes(8), 'personality reference')
        (pos, (kind, sym, add)), = obj.relocations(ref).items()
        require((pos, kind, obj.symbol(sym), add) == (0, 1, 'rust_eh_personality', 0)
                and im.cies[c]['personality_slot'] == SLOT, 'personality pointer')
        struct.pack_into('<i', common, 19, SLOT-(c+19))
        struct.pack_into('<i', placed, 17, t-(f+17))
        i, offset = obj.place(rel[start+17])
        table = obj.section(i)
        require(offset == 0 and obj.section_name(i) == '.gcc_except_table.' + obj.section_name(sec)[6:]
                and not obj.relocations(i), 'exception section')
        require(table == at(im, '.gcc_except_table', t, len(table)) ==
                src['lsda'].ljust((len(src['lsda'])+3) & ~3, b'\0'), 'full exception bytes')
        out.update(lsda=hex(t), object_section=i, table_hex=table.hex(), used=len(src['lsda']),
                   sites=src['sites'])
    require(common == im._record_bytes(c), 'placed CIE')
    require(placed == im._record_bytes(f), 'placed FDE')
    return out, dict(object_offset=base, object_hex=cie.hex(), target_hex=common.hex())


def witnesses(va, body, sites, destinations):
    """Map LSDA intervals to calls using the last byte before the return PC."""
    ins = list(capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm_lite(body, va))
    require(sum(n for _, n, _, _ in ins) == len(body), 'incomplete decode')
    bounds = {pc-va for pc, *_ in ins} | {len(body)}
    protected, tail = [], []
    pads = {p for _, _, p, _ in sites if p}
    for a, n, p, action in sites:
        require(a in bounds and a+n in bounds and p in bounds and action == 0, 'site boundaries')
    for pc, n, op, args in ins:
        i = pc-va
        data = body[i:i+n]
        if i >= min(pads):
            tail.append([hex(pc), data.hex(), op, args])
        if op != 'call':
            continue
        rows = [p for a, size, p, _ in sites if a <= i+n-1 < a+size]
        if rows and rows[0]:
            target = i+n+va+struct.unpack_from('<i', data, n-4)[0]
            require(data[:-4] in (b'\xe8', b'\xff\x15') and target == destinations[i+n-4], 'call edge')
            protected.append([hex(pc), data.hex(), hex(target), hex(va+rows[0])])
    if len(pads) == 2:
        require(tail[0][1] == 'eb00' and pads == {1748, 1750}, 'cleanup jump')
    expected = [va] if len(pads) == 1 else [0x4ef4010, 0x64dfb50, 0x57f7bd0, 0x57fbf50, 0x64df620]
    require([int(x[2], 16) for x in protected] == expected and
            {int(x[3], 16)-va for x in protected} == pads, 'cleanup xrefs')
    require(tail[-3][2] == tail[-1][2] == 'call' and
            [destinations[int(x[0], 16)-va+len(bytes.fromhex(x[1]))-4] for x in tail[-3::2]] ==
            [FREE, RESUME], 'release and resume')
    return dict(protected=protected, cleanup=tail)


def controls(im, obj, sec):
    va = 0x58e0280
    frame, start, _, _, base = obj._sites[sec, 0]
    i, _ = obj.place(obj.relocations(frame)[start+17])
    changes = [('range', frame, start+12), ('CFA', frame, start+22), ('CIE', frame, base+26),
               ('site_length', i, 11), ('landing_pad', i, 12), ('alignment', i, 23),
               ('initial_PC', frame, start+8), ('personality', frame, base+19),
               ('LSDA_pointer', frame, start+17), ('twin_LSDA', None, 0)]
    results = {}
    for name, section, off in changes:
        data = bytearray(obj.data)
        tables = TABLES.copy()
        if section is None:
            tables[va] = tables[0x58e0fa0]
        else:
            data[obj.sh[section][4]+off] ^= 1
        try:
            unwind(im, Object(data), sec, va, tables)
        except ValueError as error:
            results[name] = str(error)
        else:
            raise ValueError('control accepted: ' + name)
    # Move the LSDA addend, keeping its pointer placeholder and all code unchanged.
    rela = obj.rela[frame]
    data = bytearray(obj.data)
    field, = [p for p in range(rela[4], rela[4]+rela[5], 24)
              if struct.unpack_from('<Q', data, p)[0] == start+17]
    data[field+16] ^= 1
    try:
        unwind(im, Object(data), sec, va)
    except ValueError as error:
        results['RELA_addend'] = str(error)
    else:
        raise ValueError('accepted shifted LSDA')
    return results


def verify(im, old, built, obj):
    symbols = {census.plain(n): (s, o, length) for names, s, o, length in obj.functions() for n in names}
    bindings = json.loads((LIFE / 'bindings.json').read_bytes())
    bodies = (LIFE / 'bodies.bin').read_bytes()
    records = dict(target=SHA, dynamic=dynamic(im), cies={}, functions={})
    for index, w in enumerate(old['windows']):
        va, size = w['start'], w['end']-w['start']
        name, code, rels = built[va]
        sec, off, length = symbols[name]
        src = w['source']
        target = im.body(va, size)
        require(name == old['records'][index]['compiled_symbol'] and off == 0 and length == size
                and im.fdes[va]['end'] == va+size and sha(target) == w['target_body_sha256']
                and code == obj.section(sec) == bodies[src['offset']:src['offset']+size]
                and sha(code) == src['body_sha256'] and rels == old['relocations'][index], 'code anchor')
        placed, dest = bytearray(code), {}
        for r in rels:
            pos = r['offset']
            address, = [a for a, callers in bindings[r['symbol']].items() if hex(va) in callers]
            dest[pos] = int(address.split()[0], 16)
            require(r['width'] == 4 and r['kind'] in (2, 4, 9) and code[pos:pos+4] == bytes(4),
                    'unexpected code relocation')
            struct.pack_into('<i', placed, pos, dest[pos]+r['addend']-(va+pos))
        require(placed == target, 'placed code')
        entry, common = unwind(im, obj, sec, va)
        key = entry['cie']
        require(records['cies'].setdefault(key, common) == common, 'shared CIE')
        entry.update(symbol=name, end=hex(va+size), section=sec, compiled_sha256=sha(code),
                     target_sha256=sha(target), relocations=len(rels),
                     differences=[i for i in range(size) if code[i] != target[i]])
        if va in TABLES:
            entry.update(witnesses(va, target, entry['sites'], dest))
        if va == 0x58e0280:
            records['rejected'] = controls(im, obj, sec)
        records['functions'][hex(va)] = entry
    return records


def main():
    WORK.mkdir(parents=True, exist_ok=True)
    os.environ.update(TMPDIR=str(WORK), CARGO_NET_OFFLINE='true', CARGO_BUILD_JOBS='1', RAYON_NUM_THREADS='1')
    os.sched_setaffinity(0, {max(os.sched_getaffinity(0))})
    old = baseline()
    print(HERE.name, SHA, 'bulk not-built=20, results=0')
    with TARGET.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
        require(sha(data) == SHA, 'node digest')
        im = Image(data, {PERSONALITY: 'rust_eh_personality'})
        built, obj = build()
        again, other = build()
        require(built == again and obj.data == other.data, 'non-reproducible build')
        print('two identical lifecycle objects', sha(obj.data))
        records = verify(im, old, built, obj)
    output = (json.dumps(records, sort_keys=True, indent=1) + '\n').encode()
    (WORK / 'records.json').write_bytes(output)
    rows = records['functions'].values()
    print('code bytes=', sum(len(b) for _, b, _ in built.values()),
          'raw differences=', sum(len(r['differences']) for r in rows),
          'relocations=', sum(r['relocations'] for r in rows), 'placed mismatches=0')
    print('placed FDEs=', len(rows), 'bytes=', sum(len(r['target_fde'])//2 for r in rows),
          'shared CIEs=', len(records['cies']))
    print('exception tables=', sum('lsda' in r for r in rows), 'used=', sum(r.get('used', 0) for r in rows),
          'with padding=', sum(len(r.get('table_hex', ''))//2 for r in rows),
          'protected calls=', sum(len(r.get('protected', [])) for r in rows))
    print('rejected', records['rejected'])
    print('records.json', sha(output))
    require(output == (HERE / 'records.json').read_bytes(), 'record drift')
    print('PASS')


if __name__ == '__main__':
    main()
