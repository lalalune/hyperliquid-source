"""RE-001 #3906. Static comparison of two L1Map cursor ranges and their helpers."""
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-008-alt-state-decoders'))
import census as c
import fde_extents

MEM, FAIL, PANIC = 0x64dfb50, 0x64df570, 0x64df6b8
# Root, tree, inclusive and strict partitions, slice Location, tree table,
# diagnostics, caller, range and prefix sites, prefix.
ROWS = {
    2: (0x2dbd7c0, 0x1d66e50, 0x24c4480, 0x24c4df0, 0x644f690, 0x5cd3b4,
        (0x5cd9c1, 0x641fc80, 0x5cd9f7, 0x641fc98), 0x2bdf8f0, 0x2be83c8, 0x2be83f5, 0x2dbda10),
    6: (0x4dcdfc0, 0x4d39620, 0x57f3230, 0x57f2990, 0x64bb250, 0x913004,
        (0x913651, 0x649a678, 0x913687, 0x649a690), 0x54b66b0, 0x54bfea1, 0x54bfece, 0x4dce210),
}
FLAGS = ('rustc +1.95.0 --edition=2024 --target=x86_64-unknown-linux-gnu -O '
         '-Coverflow-checks=yes --crate-name=down --emit=obj probe.rs -Clto=thin').split()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def i32(buf, off):
    return struct.unpack_from('<i', buf, off)[0]


def frames_equal(t, frame, obj, fn):
    [(sec, pos)] = [(i, x) for i, s in enumerate(obj.sections) if s.name == '.eh_frame'
                    for x, (k, sym, add) in obj.relocs[i].items()
                    if k == 2 and sym['st_shndx'] == fn[3] and add == fn[4]]
    data = obj.bytes(sec)
    start = pos - 4 - i32(data, pos-4)
    cie = data[start:start+4+i32(data, start)]
    src = data[pos-8:pos-4+i32(data, pos-8)]
    a = frame['fde']
    dst = t.read(a, 4+i32(t.read(a, 4), 0))
    if not (frame['lsda'] is None and cie == t.read(frame['cie'], len(cie))):
        raise AssertionError()
    if not (a+4-i32(dst, 4) == frame['cie'] and a+8+i32(dst, 8) == frame['start']):
        raise AssertionError()
    if not (i32(src, 12) == len(fn[1]) and src[16] == 0):
        raise AssertionError()
    if not (src[12:].rstrip(b'\0') == dst[12:].rstrip(b'\0')):
        raise AssertionError()
    return dict(frame, cie_hex=cie.hex(), source_frame=src.hex(), target_frame=dst.hex())


def build(n):
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        for p in HERE.glob('*.rs'):
            shutil.copyfile(p, Path(tmp)/p.name)
        subprocess.run(FLAGS + [f'-Ccodegen-units={n}'], check=True, cwd=tmp)
        return [c.Obj(p) for p in sorted(Path(tmp).glob('down.down.*.o'))]


def resolve(objects, obj, sym):
    if isinstance(sym['st_shndx'], int):
        return obj, sym['st_shndx'], sym['st_value']
    [(unit, idx, off)] = [(o, s['st_shndx'], s['st_value']) for o in objects
                          for s in o.st.iter_symbols() if s.name == sym.name
                          and isinstance(s['st_shndx'], int)]
    return unit, idx, off


def data_check(t, objects, obj, sym, dest):
    o, idx, pos = resolve(objects, obj, sym)
    raw = o.bytes(idx)
    if not (pos == 0 and t.read(dest, len(raw)) == raw):
        raise AssertionError()
    if not o.relocs[idx]:
        if not (len(raw) in (49, 54)):
            raise AssertionError()
        return raw.decode()
    [(off, (kind, ref, add))] = o.relocs[idx].items()
    if not (off == 0 and kind == 1 and len(raw) == 24):
        raise AssertionError()
    unit, i, base = resolve(objects, o, ref)
    zero, length, line, col = struct.unpack('<QQII', raw)
    name = unit.bytes(i)[base+add:base+add+length]
    if not (not zero and len(name) == length and name == t.read(t.rel[dest], length)):
        raise AssertionError()
    return [name.decode(), line, col]


def compare(t, frames, obj, fn, va, targets):
    name, raw, fields, idx, at = fn
    if not (at == 0 and len(raw) == len(obj.bytes(idx))):
        raise AssertionError()
    if not (frames[va]['end'] == t.fde[va] == va + len(raw)):
        raise AssertionError()
    body = t.read(va, len(raw))
    rows = c.rows_for(fn)
    diff = c.byte_progress.compare(raw, body, rows)
    if not (diff['relocation_qualified'] and not c.operand_check(t, obj, fn, va)[1]):
        raise AssertionError()
    placed = bytearray(raw)
    for row, dest, (off, kind, sym, add) in zip(rows, targets, fields, strict=True):
        if not (not i32(raw, off) and kind in (2, 4, 9)):
            raise AssertionError()
        if kind == 9:
            if not ({MEM: 'memcmp', FAIL: 'slice_index_fail', PANIC: 'panic_fmt'}[dest] in sym.name):
                raise AssertionError()
        if not ((kind == 9) == (dest in (MEM, FAIL, PANIC))):
            raise AssertionError()
        row['binding'] = hex(dest)
        struct.pack_into('<i', placed, off, dest + add - va - off)
    if not (placed == body):
        raise AssertionError()
    eh = frames_equal(t, frames[va], obj, fn)
    for shift in (-1, 1):
        if not (not c.byte_progress.compare(raw, t.read(va+shift, len(raw)), rows)['relocation_qualified']):
            raise AssertionError()
    if len(raw) != 2248:
        masked = {r['offset']+j for r in rows for j in range(4)}
        for i in range(len(raw)):
            bad = bytearray(body)
            bad[i] ^= 1
            if not (c.byte_progress.compare(raw, bad, rows)['relocation_qualified'] == (i in masked)):
                raise AssertionError()
            if not (bad != placed):
                raise AssertionError()
    return dict(start=va, end=t.fde[va], rust_symbol=name, body_sha256=sha(raw),
                target_body_sha256=sha(body), relocations=rows, unwind=eh,
                raw_equal_bytes=diff['raw_equal_bytes'], outside=len(raw)-4*len(rows))


def run(t, frames, n):
    root, tree, le, lt, loc, table, diag, caller, call, after, prefix = ROWS[n]
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    ins = dict((x.address, x) for x in cs.disasm(t.read(caller, after+5-caller), caller))
    if not (after+5 <= t.fde[caller]):
        raise AssertionError()
    for site, dst in [(call, root), (after, prefix)]:
        if not (ins[site].bytes == b'\xe8' + struct.pack('<i', dst-site-5)):
            raise AssertionError()
    if not (ins[call-26].bytes[-1] == 1 and ins[call-21].bytes[-1] == 2):
        raise AssertionError()
    objects = build(n)
    [(obj, fn)] = [(o, f) for o in objects for f in o.funcs
                   if '5range17' in f[0] and 'L1Map' in f[0] and len(f[1]) == 577]
    if not ([k for _, k, _, _ in fn[2]] == [9, 9] + [4]*5 + [2, 9]):
        raise AssertionError()
    if not (all(add == -4 for _, _, _, add in fn[2])):
        raise AssertionError()
    dsts = [MEM, MEM, tree, le, lt, lt, le, loc, FAIL]
    rec = compare(t, frames, obj, fn, root, dsts)
    rec.update(symbol='L1Map range over two 20-byte bounds', dependency=None,
               caller=hex(caller), call_site=hex(call), caller_bytes=t.read(call-26, after+5-call+26).hex(),
               location=data_check(t, objects, obj, fn[2][7][2], loc))
    result = {root: (rec, fn[1])}
    for (off, _, sym, _), va in zip(fn[2][2:7], dsts[2:7], strict=True):
        unit, idx, pos = resolve(objects, obj, sym)
        [child] = [f for f in unit.funcs if f[0] == sym.name and f[3:] == (idx, pos)]
        if va != tree:
            if not ('partition_point' in child[0] and all(k == 9 and add == -4 for _, k, _, add in child[2])):
                raise AssertionError()
            r = compare(t, frames, unit, child, va, [MEM]*5)
            pred = 'inclusive' if va == le else 'strict'
            ops = list(cs.disasm(child[1], va))
            if not (sum(i.mnemonic == 'setle' for i in ops) == (2 if va == le else 0)):
                raise AssertionError()
            if not (sum(i.mnemonic == 'shr' and i.op_str.endswith(', 0x1f') for i in ops) == (0 if va == le else 2)):
                raise AssertionError()
            if va in result:
                if not (result[va][1] == child[1] and result[va][0]['unwind'] == r['unwind']):
                    raise AssertionError()
                result[va][0]['aliases'].append(sym.name)
                continue
            r.update(symbol='VecDeque partition_point, 80-byte rows, '+pred,
                     aliases=[sym.name], dependency='rust-alloc', caller=hex(root),
                     call_site=hex(root+off-1))
            result[va] = (r, child[1])
            continue
        if not ('find_leaf_edges_spanning_range' in child[0]):
            raise AssertionError()
        dests = [*diag[:2], PANIC, MEM, *diag[2:], PANIC]
        dests += [table if k == 2 else MEM for _, k, _, _ in child[2][7:]]
        tr = compare(t, frames, unit, child, tree, dests)
        tr['diagnostics'] = [data_check(t, objects, unit, child[2][j][2], dests[j]) for j in (0,1,4,5)]
        tabs = {resolve(objects, unit, s) for _, k, s, _ in child[2][7:] if k == 2}
        [(owner, tab, base)] = tabs
        if not (base == 0 and owner == unit and owner.bytes(tab) == bytes(64)):
            raise AssertionError()
        targets = {i.address for i in cs.disasm(child[1], tree)}
        slots = owner.relocs[tab]
        if not (sorted(slots) == list(range(0, 64, 4))):
            raise AssertionError()
        data = bytearray(64)
        for x, (k, s, add) in slots.items():
            if not (k == 2 and s['st_shndx'] == idx and s['st_value'] == 0):
                raise AssertionError()
            if not (tree + add - x%16 in targets):
                raise AssertionError()
            struct.pack_into('<i', data, x, tree + add - table - x)
        if not (data == t.read(table, 64)):
            raise AssertionError()
        tr['table'] = data.hex()
        rec['tree_control'] = tr
    if not (len(result) == 3 and result[lt][1] != result[le][1]):
        raise AssertionError()
    return result


def main():
    if not __debug__:
        raise SystemExit('Run with assertions enabled')
    t = c.Target()
    print('node115', c.SHA, sys.version.split()[0], 'capstone', capstone.__version__,
          'pyelftools', elftools.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-Vv'], text=True).strip())
    print(*FLAGS)
    frames = {r['start']: r for r in fde_extents.eh_frame_records(t.raw)[1]}
    if not (t.rel[FAIL] == 0x16817e0 and t.rel[PANIC] == 0x1680e80):
        raise AssertionError()
    with Path('artifacts/node/115/hl-node').open('rb') as file:
        elf = c.ELFFile(file)
        syms = elf.get_section_by_name('.dynsym')
        if not ([syms.get_symbol(r['r_info_sym']).name for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
                if r['r_offset'] == MEM and r['r_info_type'] == 6] == ['memcmp']):
            raise AssertionError()
    results = {}
    for n in ROWS:
        first = run(t, frames, n)
        if not (first == run(t, frames, n)):
            raise AssertionError()
        print(n, 'units, two builds agree')
        for va, (row, raw) in first.items():
            row.update(component='foundation', units=n)
            print(hex(va), hex(row['end']), row['symbol'], row['body_sha256'],
                  'raw', row['raw_equal_bytes'], 'outside', row['outside'], 'placed', len(raw))
            print('fields', [(x['offset'], x['binding']) for x in row['relocations']])
            if 'tree_control' in row:
                tr = row['tree_control']
                print('tree', hex(tr['start']), tr['raw_equal_bytes'], tr['outside'], tr['diagnostics'])
        results.update(first)
    pool, offsets, rows = bytearray(), {}, []
    for va, (r, raw) in sorted(results.items()):
        if raw not in offsets:
            offsets[raw] = len(pool)
            pool.extend(raw)
        r['offset'] = offsets[raw]
        rows.append(r)
    if not (len(offsets) == 5 and len(rows) == 6):
        raise AssertionError()
    doc = dict(target_sha256=c.SHA, crate='down', windows_total=len(rows), unique_bodies=len(offsets),
               bytes_total=sum(r['end']-r['start'] for r in rows),
               raw_equal_bytes=sum(r['raw_equal_bytes'] for r in rows), windows=rows)
    for name, data in [('census.json', (json.dumps(doc, indent=2)+'\n').encode()), ('bodies.bin', pool)]:
        p = HERE / name
        if '--write' in sys.argv:
            p.write_bytes(data)
        if not (p.read_bytes() == data):
            raise AssertionError()
        print(name, sha(data))


if __name__ == '__main__':
    main()
