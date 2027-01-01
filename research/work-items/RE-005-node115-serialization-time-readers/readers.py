"""RE-005 #3929. Trace the timestamp call tree from the compiled root."""
import argparse
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
WI = Path.cwd()/'research/work-items'
PREFIX = 'RE-005-node115-serialization-'
sys.path.insert(0, str(WI/(PREFIX+'greeting-row-chain')))
from upper import ROOT, h, three, check, sha, va, wide, get, prior
from chain import check_table

DATE = WI/(PREFIX+'datetime-decode')/'harness'
VENDOR = WI/(PREFIX+'upstream-seq-varint')/'harness/vendor/bincode-2.0.1/src'
STAMP, SIGNED, NS, DAY = 0x4ece880, 0x5659e00, 0x5821150, 0x1628f50
U32, U64, INVALID = 0x5822490, 0x58225c0, 0x5822700
EDGES = {
    STAMP: [SIGNED, NS, 0x64dfff0, 0x64e0bc8, 0x64e0270, 0x448063, 0x64df6e8],
    SIGNED: [0x928918, 0x64e6c38, 0x64e6c40],
    NS: [0x935bcc, 0x64e7f70]+[0x64e7f78]*3,
    U32: [0x935c14]+[0x64e7f78]*3,
    U64: [0x935c24]+[0x64e7f78]*2,
    INVALID: [],
    DAY: [0x46bcaa, 0x46be3b, 0x64053c0, 0x64df848, 0x6405420,
          0x64df620, 0x64053d8, 0x64df620, 0x64053f0, 0x64df520],
}
SLOTS = wide.SLOTS | {
    0x64dfff0: ('from_num_days_from_ce_opt', DAY), 0x64e0bc8: ('impxNtB9_7Display3fmt', 0x1689590),
    0x64e0270: ('impmNtB9_7Display3fmt', 0x1688a20), 0x64df6e8: ('format_inner', 0x141e3a0),
    0x64df620: ('panic_bounds_check', 0x1680cbf), 0x64df520: ('panic_const_add_overflow', 0x1681da0),
}
TARGET = dict(path=h.TARGET, sha256=h.SHA)


def signed(split):
    def part(file, start, end):
        text = (VENDOR/file).read_text()
        pos = text.index(start)
        return text[pos:text.index(end, pos)]

    sig = part('varint/decode_signed.rs', 'pub fn varint_decode_i64', 'pub fn varint_decode_i128')
    uns = part('varint/decode_unsigned.rs', 'pub fn varint_decode_u64', 'pub fn varint_decode_usize')
    err = ''.join('impl '+typ+' {\n'+part('error.rs', token, '\n}')+'\n}\n' for typ, token in [
        ('DecodeError', 'pub(crate) fn change_integer_type_to_signed'),
        ('IntegerType', 'pub(crate) const fn into_signed')])
    if split:
        uns = 'pub mod unsigned { use super::*;\n'+uns+'} use unsigned::*;\n'
    code = (sig+uns+err).replace('super::varint_decode_u64', 'varint_decode_u64')
    code = code.replace('deserialize_varint_cold_u64', 'varint_decode_u64_slow').replace('Endianness', 'Endian')
    return 'pub mod signed { use super::*;\n'+code+'} pub use signed::*;\n'


def chrono(out):
    shutil.copytree(DATE, out/'ws')
    shutil.copytree(ROOT/'src/node115-base/vendor/chrono-0.4.38', out/'ws/chrono')
    env = dict(os.environ, RUSTFLAGS='--remap-path-prefix=chrono=/home/ubuntu/hl/code_Mainnet/z_vendor/chrono')
    subprocess.run(['cargo', '+1.95.0', 'build', '-j4', '--release', '--frozen', '--offline', '-p', 'chrono',
                    '--target-dir', out/'cargo'], cwd=out/'ws', env=env, check=True)
    lib, = (out/'cargo/release/deps').glob('libchrono-*.rlib')
    return lib


def build(out, lib, jem, mode):
    out.mkdir()
    old = (DATE/'bincode_fork/src/lib.rs').read_text()
    decoder = old[old.index('impl Decode for i64'):old.index('impl<A: Decode, B: Decode>')]
    src = prior['rpc']['fork']()+signed(mode != 'flat')+decoder.replace('Endianness', 'Endian')
    src += (WI/(PREFIX+'peer-chain')/'roots.rs').read_text()
    app = (HERE/'app.rs').read_text()
    if mode == 'local':
        app = app.replace('    std::hint::black_box(u32::decode::<Dec> as *const ());', '')
    flags = ['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3', '-Coverflow-checks=yes',
             '-Csymbol-mangling-version=v0', '-Clto=thin', '--extern', 'chrono='+str(lib),
             '-Ldependency='+str(lib.parent)]
    (out/'lib.rs').write_text(src)
    (out/'node.rs').write_text(app)
    subprocess.run(flags+['--crate-type=rlib', '--crate-name=bincode_fork', 'lib.rs'], cwd=out, check=True)
    subprocess.run(flags+['-Csave-temps', '-Ccodegen-units=16', '--extern', 'tikv_jemallocator='+str(jem),
                   '-Ldependency='+str(jem.parent), '--extern', 'bincode_fork=libbincode_fork.rlib',
                   'node.rs'], cwd=out, check=True)
    return list(h.frame['collect_objs'](out))


def data(t, slots, objs, o, i, ref, dst, a, ins):
    obj, sec, val, raw = three['symbol'](objs, o, ref)
    if a in (SIGNED, NS, U32, U64):
        check(obj is o and val == 0 and raw == bytes(16), 'table')
        expected = []
        for j, (off, kind, add, sym) in enumerate(o.rel[sec]):
            _, _, idx, base, _ = o.syms[sym]
            check((off, kind, idx) == (4*j, 2, i), 'table PC32')
            expected.append(a+base+add-off)
        buf = va(t, dst, 16)
        for j in range(16):
            bad = bytearray(buf)
            bad[j] ^= 1
            three['require_failure'](lambda: check_table(bad, a, dst, expected, ins))
        return dict(table=buf.hex(), targets=check_table(buf, a, dst, expected, ins))
    if dst in (0x448063, 0x46bcaa, 0x46be3b):
        n = {0x448063: 30, 0x46bcaa: 401, 0x46be3b: 400}[dst]
        check(len(raw) == n and not obj.rel.get(sec) and raw == va(t, dst, n), 'literal')
        return dict(raw=raw.hex())
    (off, kind, add, sym), = obj.rel[sec]
    check((off, kind, len(raw)) == (val, 1, 24), 'Location')
    ptr, n, line, col = struct.unpack('<QQII', raw)
    path = three['symbol'](objs, obj, sym)[3][add:add+n]
    check(ptr == 0 and len(path) == n and path == va(t, slots[dst], n)
          and raw[8:] == va(t, dst+8, 16), 'caller metadata')
    return dict(path=path.decode(), path_va=hex(slots[dst]), line=line, column=col)


def entry(objs):
    name, = [s for _, _, s in objs if '8datetime8DateTime' in s and '6Decode6decode' in s]
    return name


def trace(t, slots, objs):
    todo = [(STAMP, entry(objs))]
    seen, rows = set(), {}
    while todo:
        a, name = todo.pop()
        if (a, name) in seen:
            continue
        seen.add((a, name))
        o, i = get(objs, name)
        b = o.section(i)
        f = t.fdes[a]
        check(t.table[a] == f['fde'] and f['range'] == len(b), 'FDE '+hex(a))
        z = t.body(a, len(b))
        ins = h.decode(z)
        pc = {p+x.size-4: x for p, x in ins.items() if 'rip' in x.op_str or x.mnemonic == 'call'}
        fields = list(h.bundle['relocations'](o, i))
        for r, (_, _, _, ref), dst in zip(fields, o.rel.get(i, []), EDGES[a], strict=True):
            x = pc.pop(r['offset'])
            sym = r['symbol']
            check(r['width'] == 4 and r['addend'] == -4, 'field shape')
            r.update(destination=hex(dst), instruction=x.bytes.hex())
            if r['type'] == 2:
                check(x.mnemonic == 'lea' and x.disp_size == 4, 'PC32')
                r['data'] = data(t, slots, objs, o, i, ref, dst, a, ins)
                continue
            if r['type'] == 9:
                role, target = SLOTS[dst]
                opcode = bytes.fromhex('488b05' if dst in (0x64e0bc8, 0x64e0270) else 'ff15')
                check(role in sym and slots[dst] == target and target in t.fdes and
                      x.bytes[:-4] == opcode, 'GOT '+sym)
                r['resolved'] = hex(target)
                if target not in EDGES:
                    continue
                dst = target
            else:
                check(a == STAMP and r['type'] == 4 and x.bytes[0] == 0xe8, 'PLT32')
            todo.append((dst, sym.removeprefix('.text.')))
        check(not pc, 'unbound PC operand')
        row = dict(start=hex(a), size=len(b), fde=hex(t.table[a]), sha256=sha(b), body=b.hex(),
                   target_sha256=sha(z), relocations=fields, **h.frame['extract_frame'](o, i),
                   **three['check_body'](a, b, z, fields))
        if a in rows:
            before = rows[a]
            check(a == INVALID and row['body'] == before['body'] and
                  h.frame['linked_program'](row) == h.frame['linked_program'](before), 'shared error')
            before['symbols'].append(name)
        else:
            rows[a] = dict(row, symbols=[name])
    check(rows.keys() == EDGES.keys() and len(rows[INVALID]['symbols']) == 3, 'closure')
    return dict(target=TARGET, windows=len(rows), rows=list(rows.values()))


def negative(t, objs, mode, root):
    o, i = get(objs, entry(objs))
    check(o.section(i).hex() == root['body'], 'unchanged caller')
    index, a, size = (0, SIGNED, 371) if mode == 'flat' else (1, NS, 198)
    fields = list(h.bundle['relocations'](o, i))
    for r, old in zip(fields, root['relocations'], strict=True):
        check(all(old[k] == v for k, v in r.items() if k != 'symbol'), 'negative RELA')
        r['destination'] = old['destination']
    three['check_body'](STAMP, o.section(i), t.body(STAMP, root['size']), fields)
    sym = fields[index]['symbol'].removeprefix('.text.')
    obj, n = get(objs, sym)
    b = obj.section(n)
    check(len(b) == size != t.fdes[a]['range'], 'negative')
    return dict(mode=mode, root_fields=fields, start=hex(a), size=size, symbol=sym, body=b.hex(),
                fields=list(h.bundle['relocations'](obj, n)))


def capture(t, slots, jem):
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        out = Path(tmp)
        lib = chrono(out)
        rec = trace(t, slots, build(out/'joint', lib, jem, 'joint'))
        rec['controls'] = [negative(t, build(out/mode, lib, jem, mode), mode, rec['rows'][0])
                           for mode in ('flat', 'local')]
        return rec


def report(t, rec):
    print('frames', h.frame['verify_records'](rec, t))
    for row in rec['rows']:
        b = bytes.fromhex(row['body'])
        three['controls'](t, row, b)
        if row['start'] == hex(STAMP):
            for j, sibling in enumerate(['0x2935ae0', '0x2cd79c0']):
                bad = list(row['relocations'])
                bad[j] = dict(bad[j], destination=sibling)
                three['require_failure'](lambda: three['check_body'](STAMP, b, t.body(STAMP, len(b)), bad))
        print(row['start'], len(b), row['raw_equal_bytes'], row['non_relocation_bytes'],
              len(row['relocations']), len(row['symbols']))
    print('size raw fixed fields', *(sum(r[k] for r in rec['rows']) for k in
          ('size', 'raw_equal_bytes', 'non_relocation_bytes')), sum(len(r['relocations']) for r in rec['rows']))
    print('rejected code, field, extent, unwind, jump-table and sibling changes')
    for r in rec.get('controls', []):
        print(r['mode'], r['start'], r['size'], t.fdes[int(r['start'], 16)]['range'])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    buf = (ROOT/h.TARGET).read_bytes()
    check(sha(buf) == h.SHA, 'node')
    print('Linux x86-64 node #115', h.SHA)
    t = h.frame['Target'](buf)
    slots = {a: d for a, k, d in struct.iter_unpack('<QQq', h.bundle['section'](t, '.rela.dyn')) if k == 8}
    parent, site = 0x59d5ea0, 0x59d5f3c
    f = t.fdes[parent]
    call = h.decode(t.body(parent, f['range']))[site-parent]
    check(t.table[parent] == f['fde'] and call.bytes[0] == 0xe8 and
          site+5+struct.unpack_from('<i', call.bytes, 1)[0] == STAMP, 'incoming call')
    print('caller', hex(parent), hex(parent+f['range']), hex(site), call.bytes.hex())
    jem = wide.allocator(ROOT/'work/serialization-joint-allocator')
    rec = capture(t, slots, jem)
    check(rec == capture(t, slots, jem), 'two builds')
    report(t, rec)
    raw = (json.dumps(rec, indent=1, sort_keys=True)+'\n').encode()
    path = HERE/'records.json'
    if args.write:
        path.write_bytes(raw)
    check(path.read_bytes() == raw, 'record drift')
    print(sha(raw), path.name)


if __name__ == '__main__':
    main()
