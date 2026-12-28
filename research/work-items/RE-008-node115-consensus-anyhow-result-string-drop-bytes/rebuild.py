"""Rebuild node #115 consensus drop glue 0x5a59ce0 (drop_in_place<Result<String, anyhow::Error>>) and compare it.

Usage from the repository root:
  python3 -B research/work-items/RE-008-node115-consensus-anyhow-result-string-drop-bytes/rebuild.py --build
  python3 -B research/work-items/RE-008-node115-consensus-anyhow-result-string-drop-bytes/rebuild.py
--build runs cargo twice into work/ (codegen-units=1 candidate, codegen-units=16 control) and
rewrites rebuilt.hex and records.json; without it the committed excerpt is recompared against
the target and every relocation destination is re-resolved. No captured binary is executed.
"""
import hashlib, json, os, re, struct, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402

TARGET = ROOT / 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TARGETS = [
    dict(name='drop_in_place<Result<String, anyhow::Error>> (argument-promoted to the cap/ptr scalar pair)',
         start=0x5a59ce0, end=0x5a59d04,
         symbol=b'drop_in_place$LT$core..result..Result$LT$alloc..string..String$C$anyhow..Error$GT$$GT$'),
]
OUT = ROOT / 'work/re008-anyhow-result-string-drop'
SDALLOCX = 0x635de30
KINDS = dict([(2, 'PC32'), (4, 'PLT32'), (9, 'GOTPCREL'), (41, 'GOTPCRELX'), (42, 'REX_GOTPCRELX')])


def shdrs(data):
    shoff = struct.unpack_from('=Q', data, 40)[0]
    entsize, count, _ = struct.unpack_from('=HHH', data, 58)
    return [struct.unpack_from('=IIQQQQIIQQ', data, shoff + i * entsize) for i in range(count)]


def va_bytes(data, va, n):
    for _, typ, flags, addr, off, size, *_ in shdrs(data):
        if typ != 8 and flags & 2 and addr <= va and va + n <= addr + size:
            return data[off + va - addr:off + va - addr + n]
    raise ValueError('VA outside allocated sections')


def sym_name(data, rows, symtab, index):
    st_name = struct.unpack_from('=I', data, symtab[4] + 24 * index)[0]
    s = rows[symtab[6]][4] + st_name
    return data[s:data.index(b'\0', s)].decode()


def function_and_relocations(data, SYMBOL_PART):
    rows = shdrs(data)
    syms = []
    for _, typ, _, _, off, size, link, _, _, _ in rows:
        if typ == 2:
            stroff = rows[link][4]
            for i in range(size // 24):
                st_name, st_info, _, _, value, sz = struct.unpack_from('=IBBHQQ', data, off + 24 * i)
                s = data[stroff + st_name:data.index(b'\0', stroff + st_name)]
                if SYMBOL_PART in s and st_info & 0xf == 2:
                    syms.append((s.decode(), value, sz))
    if len(syms) != 1:
        raise ValueError('Expected one rebuilt function symbol, found %r' % syms)
    sym, va, size = syms[0]
    relocs = []
    for _, typ, _, _, off, rsize, link, info, _, _ in rows:
        if typ == 4 and rows[info][3] <= va < rows[info][3] + rows[info][5]:
            for i in range(rsize // 24):
                r_off, r_info, addend = struct.unpack_from('=QQq', data, off + 24 * i)
                if va <= r_off < va + size:
                    relocs.append(dict(offset=r_off - va, width=4, type=r_info & 0xffffffff, addend=addend,
                                       symbol=sym_name(data, rows, rows[link], r_info >> 32)))
    relocs.sort(key=lambda r: r['offset'])
    return sym, va, va_bytes(data, va, size), relocs


def target_data():
    data = TARGET.read_bytes()
    if hashlib.sha256(data).hexdigest() != TARGET_SHA256:
        raise ValueError('Target identity differs')
    return data


def got_relative(data, slot):
    found = []
    for _, typ, flags, _, off, size, _, _, _, _ in shdrs(data):
        if typ == 4 and flags & 2:
            for i in range(size // 24):
                o, info, add = struct.unpack_from('=QQq', data, off + 24 * i)
                if o == slot:
                    found.append((info & 0xffffffff, add))
    return found


def target_destinations(data, relocs, START):
    rows = []
    for r in relocs:
        pc = START + r['offset']
        disp = struct.unpack('<i', va_bytes(data, pc, 4))[0]
        slot = pc + 4 + disp
        dyn = got_relative(data, slot)
        rows.append(dict(offset=r['offset'], got_slot=slot, slot_disk_value=struct.unpack('<Q', va_bytes(data, slot, 8))[0],
                         dynamic_relocations=[dict(type=t, addend=a) for t, a in dyn]))
    return rows


def direct_callers(data, START):
    for _, typ, flags, addr, off, size, *_ in shdrs(data):
        if typ == 1 and flags & 4 and addr <= START < addr + size:
            text = data[off:off + size]
            out = []
            for m in re.finditer(b'[\xe8\xe9]', text):
                i = m.start()
                if i + 5 <= size and addr + i + 5 + struct.unpack_from('<i', text, i + 1)[0] == START:
                    out.append(dict(pc=addr + i, opcode=text[i]))
            return out
    raise ValueError('no text section')


def fde_extent(data, START):
    import x4_drain_reachability_static as x4
    _, fdes, _ = x4.fde_extents(data)
    rows = [f for f in fdes if f['start'] <= START < f['end']]
    return [dict(start=f['start'], end=f['end'], lsda=f['lsda'], section=f['section']) for f in rows]


def cargo(units, out):
    env = dict(os.environ, CARGO_PROFILE_RELEASE_CODEGEN_UNITS=str(units),
               RUSTFLAGS='-C link-arg=-Wl,--emit-relocs', CARGO_TARGET_DIR=str(out))
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked',
                    '--manifest-path', str(HERE / 'Cargo.toml')], check=True, env=env)
    return (out / 'release' / 'anyhow-result-string-drop').read_bytes()


def build():
    data = target_data()
    built, control_bin = cargo(1, OUT / 'cgu1'), cargo(16, OUT / 'cgu16')
    records, hexes = [], []
    for t in TARGETS:
        START, END = t['start'], t['end']
        tgt = va_bytes(data, START, END - START)
        sym, va, body, relocs = function_and_relocations(built, t['symbol'])
        cmp = byte_progress.compare(body, tgt, relocs)
        csym, cva, cbody, crelocs = function_and_relocations(control_bin, t['symbol'])
        control = dict(codegen_units=16, source_length=len(cbody),
                       source_body_sha256=hashlib.sha256(cbody).hexdigest(),
                       same_length=len(cbody) == len(tgt))
        if len(cbody) == len(tgt):
            control['comparison'] = byte_progress.compare(cbody, tgt, crelocs)
        records.append(dict(name=t['name'], start=START, end=END,
                      target_body_sha256=hashlib.sha256(tgt).hexdigest(),
                      source_symbol=sym, source_va=va, source_offset=sum(len(h) for h in hexes),
                      source_length=len(body),
                      source_body_sha256=hashlib.sha256(body).hexdigest(),
                      relocations=[dict((k, r[k]) for k in ('offset', 'width', 'type', 'addend')) for r in relocs],
                      source_relocation_symbols=[r['symbol'] for r in relocs],
                      relocation_kinds=sorted(set(KINDS.get(r['type'], str(r['type'])) for r in relocs)),
                      target_relocation_destinations=target_destinations(data, relocs, START),
                      comparison=cmp, control=control, direct_callers=direct_callers(data, START),
                      fde=fde_extent(data, START)))
        hexes.append(body)
    (HERE / 'rebuilt.hex').write_text(b''.join(hexes).hex() + '\n', encoding="utf-8")
    version = subprocess.run(['rustc', '+1.95.0', '-V'], capture_output=True, text=True).stdout.strip()
    doc = dict(target_sha256=TARGET_SHA256, component='consensus', toolchain=version,
               build='cargo +1.95.0 build --release --offline --locked; lto=thin, overflow-checks, '
                     'codegen-units=1 (control: 16), tikv-jemallocator 0.6.0 global allocator, anyhow 1.0.105, '
                     '-Wl,--emit-relocs link argument (link-time only)',
               records=records)
    (HERE / 'records.json').write_text(json.dumps(doc, indent=1) + '\n', encoding="utf-8")


def check():
    doc = json.loads((HERE / 'records.json').read_text(encoding="utf-8"))
    blob = bytes.fromhex((HERE / 'rebuilt.hex').read_text(encoding="utf-8"))
    data = target_data()
    out = []
    assert [(r['start'], r['end']) for r in doc['records']] == [(t['start'], t['end']) for t in TARGETS]
    for rec in doc['records']:
        START, END = rec['start'], rec['end']
        body = blob[rec['source_offset']:rec['source_offset'] + rec['source_length']]
        tgt = va_bytes(data, START, END - START)
        assert hashlib.sha256(body).hexdigest() == rec['source_body_sha256']
        assert hashlib.sha256(tgt).hexdigest() == rec['target_body_sha256']
        cmp = byte_progress.compare(body, tgt, rec['relocations'])
        assert cmp == rec['comparison'], 'comparison drifted'
        assert cmp['relocation_qualified'] and cmp['bytes'] == END - START
        assert rec['source_relocation_symbols'] == ['_rjem_sdallocx'] * len(rec['relocations'])
        dest = target_destinations(data, rec['relocations'], START)
        assert dest == rec['target_relocation_destinations']
        for d in dest:
            assert d['slot_disk_value'] == 0 and d['dynamic_relocations'] == [dict(type=8, addend=SDALLOCX)], d
        assert direct_callers(data, START) == rec['direct_callers']
        assert fde_extent(data, START) == rec['fde'] == [dict(start=START, end=END, lsda=None, section='.text')]
        masked = set(o for r in rec['relocations'] for o in range(r['offset'], r['offset'] + 4))
        k = next(i for i in range(len(body)) if i not in masked and body[i] == tgt[i])
        bad = bytearray(body)
        bad[k] ^= 0xff
        assert not byte_progress.compare(bytes(bad), tgt, rec['relocations'])['relocation_qualified']
        try:
            byte_progress.compare(body[:-1], tgt, rec['relocations'])
        except ValueError:
            pass
        else:
            raise AssertionError('truncated body accepted')
        out.append(cmp)
    return out


def attribution():
    """Print the FDE holding each direct caller and the consensus Location lines it references."""
    data = target_data()
    closure = json.loads((ROOT / 'research/work-items/RE-008-node115-consensus-closure/records.json').read_text(encoding="utf-8"))
    loc = {}
    for fl in closure['files']:
        for l in fl['locations']:
            for d in l['referencing_fdes']:
                loc.setdefault(d, set()).add(fl['path'].split('src/')[-1] + ':' + str(l['line']))
    import x4_drain_reachability_static as x4
    _, fdes, _ = x4.fde_extents(data)
    for t in TARGETS:
        for c in direct_callers(data, t['start']):
            f = [e for e in fdes if e['start'] <= c['pc'] < e['end']]
            k = hex(f[0]['start']) if f else '?'
            print('caller', hex(c['pc']), 'fde', k, hex(f[0]['end']) if f else '?', sorted(loc.get(k, [])))


if __name__ == '__main__':
    if '--attribution' in sys.argv:
        attribution()
        sys.exit(0)
    if '--build' in sys.argv:
        build()
    for c in check():
        print(json.dumps(dict((k, c[k]) for k in ('bytes', 'raw_equal_bytes', 'relocation_bytes',
              'equal_non_relocation_bytes', 'non_relocation_bytes', 'relocation_qualified')), sort_keys=True))
