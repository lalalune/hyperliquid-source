#!/usr/bin/env python3
"""MIT. Static #115 staking unwind replay, including the stake_rows CGU counterexample."""
import csv
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / 'work/i3928-pair-b'
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as uc
from byte_progress import digest, require

TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
REG = ROOT / 'research/byte-windows/fp-staking.json'
LEDGER = HERE.parent / 'RE-002-i11364-staking-unwind-115/results.tsv'
STD = HERE.parent / 'RE-002-node115-std-vtable-link'
BATCH = HERE.parent / 'RE-008-node115-staking-identity-batch-{}'
CASES = [(4, 16), (6, 16), (6, 3), (10, 16)]


def batch(i):
    return Path(str(BATCH).format(i))


def build(i, units, base, folder):
    """One rustc invocation at a time. An empty jobserver pipe leaves just the implicit job."""
    flags = [f'-Ccodegen-units={units}' if k.startswith('-Ccodegen-units=') else k
             for k in base.FLAGS]
    cmd = ['rustc', '+1.95.0', *flags, 'probe.rs', '-o', 'libp.rlib' if i == 4 else 'lib.so']
    (folder / 'probe.rs').write_bytes((batch(i) / 'probe.rs').read_bytes())
    r, w = os.pipe()
    try:
        env = dict(os.environ, TMPDIR=str(folder), CARGO_BUILD_JOBS='1', CARGO_NET_OFFLINE='true',
                   CARGO_MAKEFLAGS=f'-j --jobserver-auth={r},{w}')
        subprocess.run(cmd, cwd=folder, env=env, check=True, pass_fds=(r, w))
    finally:
        os.close(r)
        os.close(w)
    members = (base.members((folder / 'libp.rlib').read_bytes()) if i == 4 else
               (p.read_bytes() for p in sorted(folder.glob('lib.p.*.rcgu.o')) if 'no-opt' not in p.name))
    return cmd, [uc.Object(data) for data in members]


def check_bytes(actual, expected):
    """The same exact predicate for placed bytes and controls, including all pointer fields."""
    require(actual == expected, 'record mismatch')


def compare(raw, placed, target, va):
    check_bytes(placed, target)
    for i in range(len(placed)):
        changed = bytearray(placed)
        changed[i] ^= 1
        try:
            check_bytes(changed, target)
        except ValueError:
            continue
        raise ValueError(f'accepted byte {va+i:#x}')
    for bad in (placed[:-1], placed + b'\0'):
        try:
            check_bytes(bad, target)
        except ValueError:
            continue
        raise ValueError('accepted wrong length')
    return dict(va=hex(va), object=raw.hex(), placed=placed.hex(), target=target.hex(),
                raw_diff=[i for i, (a, b) in enumerate(zip(raw, target)) if a != b],
                rejected=len(placed)+2)


def anchored(node):
    """Find CIEs by sequential record boundaries, FDE sites by the search table, DW.ref by RELA."""
    secs = {s['name']: s for s in node.sections}
    def section(name):
        s = secs[name]
        return s['address'], node.read(s['address'], s['size'])
    h, hdr = section('.eh_frame_hdr')
    a, eh = section('.eh_frame')
    require(hdr[:4] == bytes.fromhex('011b033b') and h+4+struct.unpack_from('<i', hdr, 4)[0] == a,
            'header encoding or pointer')
    require(len(hdr) == 12+8*struct.unpack_from('<I', hdr, 8)[0], 'header length')
    entries = {}
    wanted = {row['start'] for row in json.loads(REG.read_bytes())['windows']}
    for i, (pc, fde) in enumerate(struct.iter_unpack('<ii', hdr[12:])):
        if h+pc in wanted:
            require(h+pc not in entries, 'duplicate header PC')
            entries[h+pc] = (h+12+8*i, h+fde)
    pending = {f for _, f in entries.values()}
    pos, cies = 0, {}
    while pos < len(eh):
        n, = struct.unpack_from('<I', eh, pos)
        if n == 0:
            break
        end = pos+4+n
        require(n >= 4 and end <= len(eh), 'bad frame extent')
        if eh[pos+4:pos+8] == bytes(4):
            aug = uc.parse_cie(eh, pos, pos+8, end, a, 0)['augmentation']
            cies.setdefault(aug, []).append(a+pos)
        else:
            pending.discard(a+pos)
        pos = end
    require(not pending, 'header outside FDE boundaries')
    info = json.loads((STD / 'linked-comparison.json').read_bytes())
    row, = [r for r in info['records'] if r['source_symbol'] == 'rust_eh_personality']
    addr = int(row['id'].rsplit('-', 1)[1], 16)
    body = (STD / 'linked-code.bin').read_bytes()[row['offset']:row['offset']+row['length']]
    require(info['target_sha256'] == TARGET and digest(body) == row['sha256']
            and body == node.read(addr, 1439), 'personality binding')
    reloc = section('.rela.dyn')[1]
    slot, = [at for at, kind, add in struct.iter_unpack('<QQq', reloc) if (kind, add) == (8, addr)]
    require(node.relative(slot) == addr, 'DW.ref slot')
    return entries, cies, section('.gcc_except_table'), slot, addr


def measure(node, anchors, base, objs, name, row, prior, padding):
    start, end, plan = base.FUNCTIONS[name]
    wanted = 'SpecFromIterNested' if name == 'stake_rows' else name
    (o, sym, s, off, size), = [(o, nm, s, k, n) for o in objs for names, s, k, n in o.functions()
                               for nm in names if wanted in nm and 'keep_' not in nm]
    body, rels = base.Object(o.data).function(sym)
    target = node.read(start, size)
    old = row['prior_candidate']
    require(off == 0 and size == len(body) == end-start and (start, end) == (row['start'], row['end'])
            and row['component'] == 'staking' and row['target'] == 'node115'
            and digest(target) == row['target_body_sha256'] and digest(body) == old['source']['body_sha256']
            and old['source']['path'] == str((base.HERE/'bodies.bin').relative_to(ROOT)), 'body binding')
    base.check_bindings(name, target, rels)
    masks = [dict(offset=k, width=4, kind=t, addend=d) for k, t, d, _ in rels]
    result = base.compare(body, target, masks)
    require(result['relocation_qualified'], 'body differs')
    entries, cies, (lsbase, tables), slot, _ = anchors
    ha, fa = entries[start]
    frame = o.frame(s, off)
    es, p, last, (cie, desc), cp = o._sites[s, off]
    sec, rr = o.section(es), o.relocations(es)
    raw = sec[p:last]
    fr, ci = bytearray(raw), bytearray(cie)
    aug = desc['augmentation']
    ca, = [address for address in cies[aug] if address < fa]
    require(aug in ('zR', 'zPLR') and frame['range'] == size and o.place(rr[p+8]) == (s, 0)
            and raw[8:12] == bytes(4), 'PC relocation')
    struct.pack_into('<Ii', fr, 4, fa+4-ca, start-fa-8)
    lsda = None
    if aug == 'zPLR':
        kind, idx, add = rr[cp+19]
        ds, value = o.place(rr[cp+19])
        (at, (typ, fn, delta)), = o.relocations(ds).items()
        require((kind, add, o.symbol(idx), value, at, typ, o.symbol(fn), delta) ==
                (2, 0, 'DW.ref.rust_eh_personality', 0, 0, 1, 'rust_eh_personality', 0)
                and o.section(ds) == bytes(8) and cie[19:23] == bytes(4), 'personality path')
        struct.pack_into('<i', ci, 19, slot-ca-19)
        ts, offset = o.place(rr[p+17])
        data = o.section(ts)
        require(offset == 0 and o.section_name(ts) == '.gcc_except_table.' + sym
                and not o.relocations(ts) and raw[16:21] == b'\4'+bytes(4)
                and data[:2] == b'\xff\xff' and data == frame['lsda'] + bytes(2), 'LSDA extent')
        where = tables.find(data)
        require(where >= 0 and tables.find(data, where+1) == -1, 'ambiguous LSDA')
        la = lsbase+where
        struct.pack_into('<i', fr, 17, la-fa-17)
        lsda = compare(data, data, node.read(la, len(data)), la)
        lsda.update(section=o.section_name(ts), sites=frame['sites'], padding=2)
        require(all(k+n <= size and pad < size and action == 0 for k,n,pad,action in frame['sites']),
                'bad cleanup')
    else:
        require(raw[16] == 0 and frame['lsda'] is None, 'unexpected augmentation')
    require({k-p for k in rr if p <= k < last} == ({8, 17} if lsda else {8}), 'FDE fields')
    require({k-cp for k in rr if cp <= k < cp+len(cie)} == ({19} if lsda else set()), 'CIE fields')
    tf = node.read(fa, 4+struct.unpack('<I', node.read(fa, 4))[0])
    compiled_id = digest(repr([frame[k] for k in uc.FIELDS]).encode())[:16]
    require(prior['result'] == 'not-built' and int(prior['end'], 16) == end, 'ledger changed')
    record = dict(name=name, registry=row['id'], start=hex(start), end=hex(end), symbol=sym,
                  object_sha256=digest(o.data), object_fde=p, object_cie=cp, frame_section_size=len(sec),
                  compiled_record=compiled_id, node_record=prior['node_record'], code_sha256=digest(body),
                  target_sha256=digest(target), raw_code_equal=result['raw_equal_bytes'],
                  unmasked_equal=result['equal_non_relocation_bytes'], xrefs=[
                      [k,t,d,symbol,hex(dest)] for (k,t,d,symbol),(_,_,_,dest,_) in zip(rels,plan)],
                  cie=compare(cie, ci, node.read(ca, len(ci)), ca), lsda=lsda,
                  header_va=hex(ha), header_hex=node.read(ha,8).hex())
    if padding:
        require(last == len(sec) and len(fr) == len(tf)+4 and fr[4:-4] == tf[4:]
                and uc.trimmed(frame['cfa']) == uc.strip_lsda(tf[16:], 27)
                and compiled_id != prior['node_record'], 'expected terminal padding mismatch')
        record['fde'] = dict(va=hex(fa), object=raw.hex(), placed=fr.hex(), target=tf.hex(),
                             mismatch='length and four extra terminal DW_CFA_nop')
    else:
        record['fde'] = compare(raw, fr, tf, fa)
        require(compiled_id == prior['node_record'], 'ledger digest')
    return record


def main():
    WORK.mkdir(parents=True, exist_ok=True)
    node = runpy.run_path(str(batch(4)/'verify.py'))['base'].Node()
    require(digest(node.data) == TARGET, 'wrong node')
    anchors = anchored(node)
    windows = {r['start']: r for r in json.loads(REG.read_bytes())['windows']}
    with LEDGER.open() as f:
        prior = {int(r['start'], 16): r for r in csv.DictReader(f, delimiter='\t')}
    inputs = [STD/'linked-code.bin', STD/'linked-comparison.json']
    inputs += [ROOT/'tools'/f'{k}.py' for k in ('unwind_compare_115','byte_progress','elf_index','reproduce','fde_extents')]
    inputs += [batch(i)/'verify.py' for i in (1,2,3,4,6,8,10)]
    inputs += [batch(i)/'probe.rs' for i in (4,6,10)]
    result = dict(target_sha256=TARGET, personality=hex(anchors[4]), relative_slot=hex(anchors[3]),
                  inputs={str(p.relative_to(ROOT)): digest(p.read_bytes()) for p in inputs},
                  rustc=subprocess.check_output(['rustc','+1.95.0','-vV'], text=True), builds=[])
    require('59807616e1fa2540724bfbac14d7976d7e4a3860' in result['rustc'], 'rustc version')
    exact = []
    for i, units in CASES:
        packet = runpy.run_path(str(batch(i)/'verify.py'))
        base = packet['base']
        (packet['check_slots'] if i == 4 else packet['check_data'])(node)
        padding = (i,units) == (6,16)
        runs = []
        for _ in range(2):
            with tempfile.TemporaryDirectory(dir=WORK) as tmp:
                cmd, objects = build(i, units, base, Path(tmp))
                rows = [measure(node, anchors, base, objects, name, windows[a], prior[a], padding)
                        for name, (a, _, _) in base.FUNCTIONS.items()]
                runs.append(rows)
        require(runs[0] == runs[1], 'two builds differ')
        result['builds'].append(dict(batch=i, command=cmd, repeats=2, records=rows))
        if not padding:
            exact.extend(rows)
        for row in rows:
            print(i, units, row['name'], row['start'], row['compiled_record'], row['node_record'],
                  'padding' if padding else 'equal', flush=True)
    require(len({r['start'] for r in exact}) == len(exact) == 6, 'scope')
    pairs = [r[k] for r in exact for k in ('fde','cie','lsda') if r[k]]
    result['metrics'] = dict(windows=len(exact), code=sum(int(r['end'],16)-int(r['start'],16) for r in exact),
        raw_code_equal=sum(r['raw_code_equal'] for r in exact), unmasked_equal=sum(r['unmasked_equal'] for r in exact),
        relocations=sum(len(r['xrefs']) for r in exact), controls=sum(p['rejected'] for p in pairs),
        raw_equal_fdes=sum(not r['fde']['raw_diff'] for r in exact),
        placed_fdes=len(exact), placed_bytes=sum(len(r['fde']['placed'])//2 for r in exact),
        distinct_cie_bytes=sum(len(b)//2 for b in {r['cie']['placed'] for r in exact}),
        lsda_bytes=sum(len(r['lsda']['placed'])//2 for r in exact if r['lsda']))
    raw = json.dumps(result, indent=2)+'\n'
    print(result['metrics'])
    dest = HERE/'records.json'
    if sys.argv[1:] == ['--write']:
        dest.write_text(raw, encoding="utf-8")
    else:
        require(not sys.argv[1:] and dest.read_text(encoding="utf-8") == raw, 'records differ')
        print('PASS: repeat builds, placement, controls, committed records')


if __name__ == '__main__':
    main()
