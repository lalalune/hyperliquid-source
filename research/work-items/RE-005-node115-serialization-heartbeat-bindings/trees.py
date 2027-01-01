"""RE-005. Follow both long sort slots from the heartbeat weight trees."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
peer = runpy.run_path(str(ROOT/'research/work-items/RE-005-node115-serialization-peer-tree/peer.py'))
h, three, check, sha = (peer[k] for k in ('h', 'three', 'check', 'sha'))
frame = h.frame
GOT = peer['GOT'] | {0x64e5180: ('driftsort_main', 0x4f45180), 0x64e5468: ('driftsort_main', 0x4f39af0)}
GOT.update({0x64eb690: ('quicksort', 0x4e9a0e0), 0x64eb7f8: ('quicksort', 0x4eacf10)})
GOT.update({0x64df570: ('slice_index_fail', 0x16817e0), 0x64df6b8: ('panic_fmt', 0x1680e80),
            0x64dfb58: ('panic_on_ord_violation', 0x1686060)})
IMPORTS = {0x64df568: 'memmove', 0x64df508: 'memcpy', 0x64dfb50: 'memcmp'}
ROOTS = [(0x2dd27c0, 170, 0x239f350, 'stakes'), (0x2db0090, 105, 0x23a87b0, 'weights')]
SHARED = {0x22c1710, 0x231e050, 0x1cf3e00, 0x26c6ef0}
LONG = {0x4f45180, 0x4f39af0, 0x4f673a0, 0x4faa980}
LIMITS = {0x231dc90: (156, 233), 0x4e9a0e0: (1524, 1508), 0x4eacf10: (1524, 1508)}

tree="""#[inline(never)]
pub fn tree(rows: Vec<([u8; 20], u64)>) -> std::collections::BTreeMap<[u8; 20],u64> {
        rows.into_iter().collect()
}
"""
def build(out,units=8):
    flags=['rustc','+1.95.0','-Copt-level=3','-Coverflow-checks=yes','-Csymbol-mangling-version=v0']
    def run(*args):
        subprocess.run(flags+list(args),cwd=out,check=True)
    run('--edition=2024','--crate-name=jem_shim','--crate-type=rlib','-Cembed-bitcode=yes','-Ccodegen-units=1',ROOT/'research/work-items/RE-005-node115-serialization-codec-wave5/harness/jem_shim.rs')
    flags+=['--edition=2021','-Clto=thin']
    (out/'tree.rs').write_text(tree)
    refs=['--extern','jem_shim=libjem_shim.rlib']
    code='#[global_allocator] static ALLOC: jem_shim::JemShim = jem_shim::JemShim; fn main() {'
    for cr in ['weights','stakes']:
        run('--crate-type=rlib','--crate-name='+cr,f'-Ccodegen-units={units}','tree.rs')
        refs+=['--extern',cr+'=lib'+cr+'.rlib']
        code+='std::hint::black_box('+cr+'::tree as *const ());'
    (out/'main.rs').write_text(code+'}')
    run('--crate-name=node','-Ccodegen-units=16','-Csave-temps','-Ldependency=.',*refs,'main.rs')
    return list(frame['collect_objs'](out))


def capture(t, slots, units):
    sort = units == 4
    shared = {0x4e62730, 0x53f6c70} if sort else SHARED
    limits = {} if sort else LIMITS
    allowed = shared | ({0x4e9a0e0, 0x4eacf10} if sort else LONG)
    roots = [(0x4f45180, 168, 0x4f673a0, 'stakes'), (0x4f39af0, 168, 0x4faa980, 'weights')] if sort else ROOTS
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        objs = build(Path(tmp), units)
    rows, gaps = {}, {}
    for caller, field, start, tag in roots:
        x = t.body(caller, t.fdes[caller]['range'])
        check(x[field-1] == 0xe8 and caller+field+4+struct.unpack_from('<i', x, field)[0] == start, 'caller')
        role = '5drift4sort' if sort else '8BTreeMap'
        root, = [s for o, i, s in objs if s.endswith(tag) and role in s and len(o.section(i)) == t.fdes[start]['range']]
        todo = [(start, root)]
        seen = set()
        while todo:
            a, name = todo.pop(0)
            if (a, name) in seen:
                continue
            seen.add((a, name))
            (o, idx, _), = [v for v in objs if v[2] == name]
            b, f = o.section(idx), t.fdes[a]
            check(t.table[a] == f['fde'], 'FDE start')
            z = t.body(a, f['range'])
            if a in limits:
                check((len(b), len(z)) == limits[a], 'boundary')
                gaps.setdefault(hex(a), []).append(dict(symbol=name, size=len(b), sha256=sha(b),
                                                         target_size=len(z), target_sha256=sha(z)))
                continue
            check(len(b) == len(z) and a in allowed | {start}, 'extent '+hex(a))
            rels = list(h.bundle['relocations'](o, idx))
            operands = {pc+i.size-4:i for pc,i in h.decode(z).items()
                        if 'rip' in i.op_str or i.mnemonic == 'call' and i.imm_size == 4}
            for r, (off, kind, add, ref) in zip(rels, o.rel.get(idx, []), strict=True):
                i = operands.pop(off)
                check(add == -4 and off == r['offset'] and b[off:off+4] == bytes(4), 'operand')
                dst = a+off+4+struct.unpack_from('<i', z, off)[0]
                sym = r['symbol'].removeprefix('.text.')
                r.update(destination=hex(dst), instruction=i.bytes.hex())
                if kind == 4:
                    check(i.bytes[0] == 0xe8, 'direct')
                    if dst == 0x63f0a50:
                        check(sym == '_Unwind_Resume', 'unwind')
                    else:
                        todo.append((dst, sym))
                elif kind == 2:
                    check(i.mnemonic == 'lea', 'literal')
                    r['literal'] = peer['literal'](t, slots, objs, o, ref, dst)
                else:
                    check(kind == 9 and i.disp_size == 4, 'GOT type')
                    if dst in IMPORTS:
                        check(sym == IMPORTS[dst], 'import')
                    else:
                        role, val = GOT[dst]
                        check(role in sym and slots[dst] == val, 'slot '+sym)
                        r['slot'] = hex(val)
                        if val in LONG or val in LIMITS:
                            todo.append((val, sym))
            if a == 0x4e62730:
                # Recursion within a section needs no linker relocation.
                check(sorted(operands) == [59, 81, 107], 'recursive sites')
                for off, ins in operands.items():
                    check(ins.bytes[0] == 0xe8 and off+4+struct.unpack_from('<i', b, off)[0] == 0,
                          'recursive destination')
            else:
                check(not operands, 'uncovered operand '+hex(a))
            metrics = three['check_body'](a, b, z, rels)
            row = dict(start=hex(a), size=len(b), fde=hex(f['fde']), symbol=name,
                       source_hex=b.hex(), sha256=sha(b), target_sha256=sha(z), relocations=rels,
                       **frame['extract_frame'](o,idx), **metrics)
            if a in rows:
                prior = rows[a]
                check(a in shared and name != prior['symbol'] and row['sha256'] == prior['sha256'], 'fold')
                trial = dict(target=dict(sha256=h.SHA), windows=1, rows=[row])
                frame['verify_records'](trial, t)
                prior['second_symbol'] = name
                prior['second_relocations'] = rels
            else:
                rows[a] = row
    check({a for a,r in rows.items() if 'second_symbol' in r} == shared, 'shared addresses')
    check(len(rows) == (6 if sort else 10) and set(gaps) == set(map(hex, limits)), 'scope')
    return dict(target=dict(path=h.TARGET, sha256=h.SHA), windows=len(rows),
                rows=list(rows.values()), boundaries=gaps)


def combined(t, slots):
    first = capture(t, slots, 8)
    second = capture(t, slots, 4)
    rows = {r['start']: r for r in first['rows']}
    for r in second['rows']:
        prior = rows.get(r['start'])
        if prior is None:
            r['units'] = 4
            rows[r['start']] = r
        else:
            check(prior['sha256'] == r['sha256'] and prior['start'] in ('0x4f673a0', '0x4faa980'), 'overlap')
            prior['four_unit_symbol'] = r['symbol']
            prior['four_unit_relocations'] = r['relocations']
    frame['verify_records'](second, t)
    check(len(rows) == 14, 'union')
    first.update(windows=len(rows), rows=list(rows.values()))
    return first


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    data = (ROOT/h.TARGET).read_bytes()
    check(sha(data) == h.SHA, 'digest')
    print('Linux x86-64 node #115', h.SHA)
    t = frame['Target'](data)
    slots = {a:d for a,k,d in struct.iter_unpack('<QQq', h.bundle['section'](t, '.rela.dyn')) if k == 8}
    imports = {a:k>>32 for a,k,_ in struct.iter_unpack('<QQq', h.bundle['section'](t, '.rela.dyn'))
               if k & 0xffffffff == 6}
    syms = h.bundle['section'](t, '.dynsym')
    names = h.bundle['section'](t, '.dynstr')
    for addr, name in IMPORTS.items():
        offset, = struct.unpack_from('<I', syms, 24*imports[addr])
        check(names[offset:].split(bytes(1), 1)[0] == name.encode(), 'import')
    report = combined(t, slots)
    check(report == combined(t, slots), 'repeat')
    print('unwind', frame['verify_records'](report, t))
    rows = report['rows']
    by_start = {int(r['start'], 16): r for r in rows}
    for row in rows:
        three['controls'](t, row, bytes.fromhex(row['source_hex']))
        print(row['start'], row['size'], row['raw_equal_bytes'], row['non_relocation_bytes'], len(row['relocations']))
    for a, b in [(0x239f350, 0x23a87b0), (0x4f45180, 0x4f39af0), (0x4f673a0, 0x4faa980), (0x4e9a0e0, 0x4eacf10)]:
        first, other = by_start[a], by_start[b]
        check(first['sha256'] == other['sha256'], 'unplaced twins')
        three['require_failure'](lambda: three['check_body'](a, bytes.fromhex(first['source_hex']),
                                t.body(a,first['size']), other['relocations']))
    print('total', *(sum(row[k] for row in rows) for k in ('size','raw_equal_bytes','non_relocation_bytes')))
    print('fields', sum(len(r['relocations']) for r in rows), 'literals',
          sum('literal' in v for r in rows for v in r['relocations']))
    print('rejected per-byte mutations, truncations, unwind changes, four field-list swaps')
    path = HERE/'trees.json'
    raw = (json.dumps(report, indent=1, sort_keys=True)+'\n').encode()
    if args.write:
        path.write_bytes(raw)
    check(raw == path.read_bytes(), 'drift')
    print(sha(raw), path.name)


if __name__ == '__main__':
    main()
