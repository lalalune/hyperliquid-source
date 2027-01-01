"""RE-005 #3929. Peer-map readers and the two B-tree bulk builders."""
from pathlib import Path
import argparse
import json
import struct
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
WI = ROOT/'research/work-items'
sys.path.insert(0, str(WI/'RE-005-node115-serialization-header-inline-address'))
from replay import h, three, sha, check


GOT = {
    0x64df480: ('malloc', 0x6355830), 0x64df730: ('5panic', 0x1680e60),
    0x64df4a0: ('_rjem_sdallocx', 0x635de30), 0x64df490: ('handle_alloc_error', 0x141e251),
    0x64df830: ('unwrap_failed', 0x1680c10), 0x64df588: ('realloc', 0x635a7a0),
    0x64df498: ('handle_error', 0x141e264), 0x64e8678: ('driftsort_main', 0x4f3a610),
    0x64e52d8: ('driftsort_main', 0x4f3ac90),
}


def build(out, tree=True, split=True):
    harness = WI/'RE-005-node115-serialization-codec-wave5/harness'
    flags = ['rustc', '+1.95.0', '-Copt-level=3', '-Coverflow-checks=yes', '-Csymbol-mangling-version=v0']
    def run(*args):
        subprocess.run(flags+list(args), cwd=out, check=True)
    types = (harness/'types_map.rs').read_text()
    main = (harness/'map_decode.rs').read_text()
    for enabled, name in ((split, 'split'), (tree, 'types_crate::tree')):
        if enabled:
            main = main.replace('fn main() {', 'fn main() {std::hint::black_box('+name+' as *const ());')
    (out/'types_map.rs').write_text(types+((HERE/'tree.rs').read_text() if tree else ''))
    (out/'map_decode.rs').write_text(main+((HERE/'split.rs').read_text() if split else ''))
    run('--edition=2024', '--crate-type=rlib','-Cembed-bitcode=yes','-Ccodegen-units=1',harness/'jem_shim.rs')
    flags += ['--edition=2021','-Clto=thin']
    run('--crate-type=rlib','--crate-name=bincode_fork',harness/'lib_decode.rs')
    flags += ['--extern','bincode_fork=libbincode_fork.rlib']
    run('--crate-type=rlib','--crate-name=types_crate','types_map.rs')
    run('--crate-name=l1','-Ccodegen-units=16','-Csave-temps','-Ldependency=.',
        '--extern','jem_shim=libjem_shim.rlib','--extern','types_crate=libtypes_crate.rlib','map_decode.rs')
    return list(h.frame['collect_objs'](out))

ROOTS = (0x2dd2980, 0x4de6210)
# (caller index, displacement offset, lower address, upper address)
CHAIN = [(0, 490, 0x23a3800, 0x515d170), (1, 180, 0x1d0e4d0, 0x4cbd730),
         (2, 348, 0x2673500, 0x4d58320), (1, 20, 0x22c48d0, 0x5ad1040),
         (0, 107, 0x24d6e80, 0x580bbf0), (0, 247, 0x26ca410, 0x53ef680),
         (1, 287, 0x26ca410, 0x53ef680), (2, 1180, None, 0x4c93c20),
         (4, 279, 0x231e050, 0x5963a10), (5, 350, 0x2489650, 0x57bf390)]


def va(t, a, n):
    sec, = [s for s in t.secs.values() if s['address'] <= a and a+n <= s['address']+s['size'] and s['address']]
    start = sec['offset']+a-sec['address']
    return t.data[start:start+n]


def literal(t, slots, objs, obj, ref, dst):
    resolve = three['symbol']
    o, sec, v, raw = resolve(objs, obj, ref)
    if dst not in slots:
        check(raw and raw == va(t, dst, len(raw)), 'literal bytes')
        return raw.hex()
    (off, kind, add, sym), = o.rel[sec]
    check((off, kind, len(raw)) == (v, 1, 24) and raw[:8] == bytes(8), 'location')
    n, line, col = struct.unpack_from('<QII', raw, 8)
    path = resolve(objs, o, sym)[3][add:add+n]
    check(len(path) == n and path == va(t, slots[dst], n) and raw[8:] == va(t, dst+8, 16), 'path')
    return [path.decode(), line, col]


def run(t, slots, upper, tree=True):
    a = ROOTS[upper]
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        objs = build(Path(tmp), tree, upper)
    root, = [s for o, i, s in objs if '3Map' in s and '6Decode6decode' in s and 'NodeIp' in s and len(o.section(i)) == 599]
    name = root
    rows, blob = [], b''
    for parent, field, low, high in [(None, None, a, a), *CHAIN]:
        dst = high if upper else low
        if not dst:
            continue
        if parent is not None:
            edge, = [r for r in rows[parent]['relocations'] if r['offset'] == field]
            check(edge['type'] == 4 and int(edge['destination'], 16) == dst, 'edge')
            name = edge['symbol'].removeprefix('.text.')
        (o, idx, _), = [x for x in objs if x[2] == name]
        b = o.section(idx)
        if not tree and parent == 0:
            check(len(b) == 380, 'negative from_iter')
            return b
        f = t.fdes[dst]
        check(t.table[dst] == f['fde'] and len(b) == f['range'], 'extent '+hex(dst))
        z = t.body(dst, len(b))
        rels = list(h.bundle['relocations'](o, idx))
        operands = {pc+i.size-4:i for pc,i in h.decode(z).items()
                    if 'rip' in i.op_str or i.mnemonic == 'call' and i.imm_size == 4}
        for r, (_, _, _, ref) in zip(rels, o.rel.get(idx, []), strict=True):
            off = r['offset']
            i = operands.pop(off)
            check(r['addend'] == -4 and b[off:off+4] == bytes(4), 'pc-relative')
            dest = dst+off+4+struct.unpack_from('<i', z, off)[0]
            r['destination'] = hex(dest)
            r['instruction'] = i.bytes.hex()
            if r['type'] == 4:
                check(i.bytes[0] == 0xe8 and (dest in t.fdes or dest == 0x63f0a50), 'direct')
            elif r['type'] == 2:
                check(i.mnemonic == 'lea' and i.disp_size == 4, 'lea')
                if dest not in t.fdes:
                    r['literal'] = literal(t, slots, objs, o, ref, dest)
            else:
                if dest in (0x64df568,0x64df508):
                    check(r["symbol"] == ("memcpy" if dest == 0x64df508 else "memmove") and r["type"] == 9, "import")
                    continue
                check(r['type'] == 9 and i.disp_size == 4 and dest in slots, 'slot '+hex(dest))
                role, value = GOT[dest]
                check(role in r['symbol'] and slots[dest] == value, 'GOT binding')
                r['slot'] = hex(slots[dest])
        check(not operands, 'uncovered operands')
        if dst == a:
            check([int(r['destination'], 16) for r in rels[:2]] ==
                  ([0x5aaa460, 0x58251a0] if upper else [0x26e5710, 0x232cd90]), 'reader pair')
        c = three['check_body'](dst, b, z, rels)
        if parent == 1 and field == 287:
            check(rows[6]['start'] == hex(dst) and rows[6]['sha256'] == sha(b)
                  and rows[6]['symbol'] != name and not rels, 'shared sort')
            rows[6]['other_symbol'] = name
            continue
        rows.append(dict(start=hex(dst), size=len(b), fde=hex(f['fde']), symbol=name, offset=len(blob),
                         sha256=sha(b), target_sha256=sha(z), relocations=rels, **h.frame['extract_frame'](o,idx), **c))
        blob += b
    check(len(rows) == 9+upper, 'chain')
    return rows, blob


def capture(t, slots):
    rows, blob = [], b''
    for upper in (False, True):
        part, code = run(t, slots, upper)
        for row in part:
            row['offset'] += len(blob)
        rows.extend(part)
        blob += code
    return dict(target=dict(path=h.TARGET, sha256=h.SHA), rows=rows, windows=len(rows)), blob


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    data = (ROOT/h.TARGET).read_bytes()
    check(sha(data) == h.SHA, 'digest')
    print('Linux x86-64 node #115', h.SHA)
    t = h.frame['Target'](data)
    slots = {a:d for a,k,d in struct.iter_unpack('<QQq', h.bundle['section'](t, '.rela.dyn')) if k == 8}
    imports = {a:k>>32 for a,k,_ in struct.iter_unpack('<QQq', h.bundle['section'](t, '.rela.dyn'))
               if k & 0xffffffff == 6}
    syms = h.bundle['section'](t, '.dynsym')
    names = h.bundle['section'](t, '.dynstr')
    for addr, name in [(0x64df508, b'memcpy'), (0x64df568, b'memmove')]:
        offset, = struct.unpack_from('<I', syms, 24*imports[addr])
        check(names[offset:].split(bytes(1), 1)[0] == name, 'import')
    for caller, start in zip((0x2e466b0, 0x5aac7c0), ROOTS, strict=True):
        ins = h.decode(t.body(caller, t.fdes[caller]['range']))
        pc, = [caller+off for off, i in ins.items() if i.mnemonic == 'call'
               and i.bytes[0] == 0xe8 and caller+i.operands[0].imm == start]
        print('caller', hex(caller), hex(pc), hex(start))
    report, blob = capture(t, slots)
    check((report, blob) == capture(t, slots), 'repeat')
    print('unwind', h.frame['verify_records'](report, t))
    rows = report['rows']
    for row in rows:
        a = int(row['start'], 16)
        n, p = row['size'], row['offset']
        b = blob[p:p+n]
        three['controls'](t, row, b)
        print(hex(a), n, row['raw_equal_bytes'], row['non_relocation_bytes'], len(row['relocations']))
    print('total', *(sum(row[k] for row in rows) for k in ('size','raw_equal_bytes','non_relocation_bytes')))
    print('fields', sum(len(r['relocations']) for r in rows))
    print('data', sum('literal' in r for row in rows for r in row['relocations']))
    for i in (0, 1):
        low, high = rows[i], rows[i+9]
        check(low['sha256'] == high['sha256'] and low['symbol'] == high['symbol'], 'shared object')
        a = int(low['start'],16)
        n, p = low['size'], low['offset']
        three['require_failure'](lambda: three['check_body'](a, blob[p:p+n], t.body(a,n), high['relocations']))
    check(rows[2]['symbol'] == rows[11]['symbol'] and (rows[2]['size'],rows[11]['size']) == (1905,1408),
          'bulk_push specialization')
    other = run(t, slots, False, False)
    report['negative'] = dict(offset=len(blob), size=len(other), sha256=sha(other))
    blob += other
    print('without tree consumer', len(other), 'expected 381')
    print('rejected per-byte mutations, truncations, unwind changes, field-list swaps')
    for name, raw in [('bodies.bin', blob), ('records.json', (json.dumps(report, indent=1, sort_keys=True)+'\n').encode())]:
        if args.write:
            (HERE/name).write_bytes(raw)
        check(raw == (HERE/name).read_bytes(), 'output drift '+name)
        print(sha(raw), name)


if __name__ == '__main__':
    main()
