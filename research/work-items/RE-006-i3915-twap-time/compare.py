"""Static node #115 RE-006 state writer comparison."""
import argparse
import io
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
ITEMS = ROOT / 'research/work-items'
sys.path.insert(0, str(ITEMS / 'RE-006-i3915-twap-link'))
import verify as link
from verify import check, equal, flip, reject, sha, word

STARTS = (0x5a0bcd0, 0x5a0c010)
PREFIX = 'node115-twap-state-time-'
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def compile_writer(tmp, jobs=4):
    model = tmp / 'model/harness'
    shutil.copytree(link.TWAP / 'harness', model)
    manifest = model / 'Cargo.toml'
    manifest.write_text(manifest.read_text(encoding="utf-8").replace('../../RE-012-', f'{ITEMS}/RE-012-'), encoding="utf-8")
    rs = model / 'src/twap.rs'
    needle = '#[derive(Serialize)]\npub struct Time(pub chrono::NaiveDateTime);'
    check(rs.read_text(encoding="utf-8").count(needle) == 1, 'source revision')
    rs.write_text(rs.read_text(encoding="utf-8").replace(needle, (HERE / 'time.rs').read_text(encoding="utf-8")), encoding="utf-8")
    main = model / 'src/main.rs'
    main.write_text(main.read_text(encoding="utf-8").replace('fn main() {', '''fn main() {
    black_box(f::<Vec<NamedTime>> as fn(&_) -> _);'''), encoding="utf-8")
    subprocess.run(['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked',
                    '-j', str(jobs), '--bin', 'named', '--manifest-path', str(manifest),
                    '--target-dir', str(tmp), '--', '-Cmetadata=twap'],
                   env=dict(os.environ, RUSTFLAGS='-C save-temps'), check=True)


def extract(tmp):
    out, helpers = {}, {}
    for path in (tmp / 'release/deps').glob('named-*.named.*rcgu.o'):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        st = obj.get_section_by_name('.symtab')
        for s in st.iter_symbols():
            ix = s['st_shndx']
            if not isinstance(ix, int) or s['st_info']['type'] != 'STT_FUNC':
                continue
            sec = obj.get_section(ix)
            if 'write_time' in s.name:
                helpers[s.name] = s['st_size']
            if ('TwapState' not in s.name or '9serialize17h' not in s.name or
                    not s.name.startswith('_ZN22orderbook_twap_writers4twap') or
                    sec.name != '.text.'+s.name):
                continue
            b = sec.data()
            check(s['st_value'] == 0 and len(b) == s['st_size'] and len(b) not in out, 'extent')
            rows = []
            rela = obj.get_section_by_name('.rela'+sec.name)
            if rela is None:
                check(len(b) == 3, 'unexpected additional writer')
                continue
            check(rela['sh_info'] == ix, 'RELA section')
            for r in rela.iter_relocations():
                sym = st.get_symbol(r['r_info_sym'])
                j = sym['st_shndx']
                kind = r['r_info_type']
                name = sym.name or obj.get_section(j).name.removeprefix('.text.')
                row = dict(offset=r['r_offset'], kind=kind, addend=r['r_addend'], width=4)
                if kind == 2:
                    source = obj.get_section(j)
                    check(source.name.startswith('.rodata') and sym['st_value'] == 0, 'key')
                    row['literal'] = source.data().decode()
                else:
                    row['symbol'] = name
                if 'serialize_field' in name:
                    field = obj.get_section(j)
                    check(sym['st_value'] == 0 and field.name == '.text.'+name, 'field symbol')
                    row['field_hash'] = sha(field.data())
                    for entry in obj.get_section_by_name('.rela'+field.name).iter_relocations():
                        if entry['r_info_type'] == 2:
                            key = st.get_symbol(entry['r_info_sym'])
                            row['key'] = obj.get_section(key['st_shndx']).data().decode()
                            break
                rows.append(row)
            frame = obj.get_section_by_name('.eh_frame').data()
            pc, = [r['r_offset'] for r in obj.get_section_by_name('.rela.eh_frame').iter_relocations()
                   if r['r_info_type'] == 2 and r['r_addend'] == 0 and
                   st.get_symbol(r['r_info_sym'])['st_shndx'] == ix]
            c = pc-4-word(frame, pc-4)
            check(word(frame, pc) == 0 and word(frame, pc+4) == len(b), 'object FDE')
            out[len(b)] = (s.name, b, rows, frame[c:c+4+word(frame, c)],
                           frame[pc-8:pc-4+word(frame, pc-8)])
    check(sorted(out) == [582, 825], 'state bodies')
    for _, _, rows, _, _ in out.values():
        row, = [r for r in rows if 'write_time' in r.get('symbol', '')]
        row['helper_size'] = helpers[row['symbol']]
    return out


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        compile_writer(Path(tmp))
        return extract(Path(tmp))


def time_link(t, owned):
    a, i = (0x549b950, 0xad) if owned else (0x549b410, 0xab)
    b = t.code(a)
    check(b[i-18:i-15] == bytes.fromhex('488d15') and
          b[i-8:i-3] == bytes.fromhex('b904000000') and b[i] == 0xe8, 'outside time call')
    literal = a+i-11+struct.unpack_from('<i', b, i-15)[0]
    dest = a+i+5+struct.unpack_from('<i', b, i+1)[0]
    helper = t.code(dest)
    check(t.read('.rodata', literal, 4) == b'Time' and len(helper) == 172 and
          b'_ExtStru' in helper and bytes.fromhex('4881f163740000') in helper,
          'newtype name and extension test')
    print(f'Time witness {a:#x}+{i:#x} literal {literal:#x} callee {dest:#x} size {len(helper)}')
    return literal, dest


def callers(t, a, owned):
    starts, i = ((0x5312680, 0x5317dc0), 0x138) if owned else ((0x52795c0, 0x52aec30), 0x3d0)
    for start in starts:
        b = t.code(start)
        ins = {pc-start: (n, op, arg) for pc, n, op, arg in CS.disasm_lite(b, start)}
        equal(ins[i], (5, 'call', hex(a)))
        print(f'caller {start:#x}..{start+len(b):#x} +{i:#x} -> {a:#x}')


def place(t, a, b, rows, linked, fields):
    owned = a == STARTS[0]
    check(len(b) == (825 if owned else 582) and len(rows) == (18 if owned else 19), 'bounds')
    time, helper = time_link(t, owned)
    pool = link.literals(t)
    pool.update({b'n': pool[b's']+1, b'e': pool[b's']+2, b'Time': time})
    out = bytearray(b)
    events = []
    for row in rows:
        i, k = row['offset'], row['kind']
        check(row['addend'] == -4 and b[i:i+4] == bytes(4), 'RELA')
        name = row.get('symbol', '')
        if k == 2:
            key = row['literal'].encode()
            x = pool[key]
            equal(t.read('.rodata', x, len(key)), key)
            check(b[i-2] == 0x8d and b[i-1] & 0xc7 == 5, 'LEA')
        elif k == 9:
            check('to_hex_raw' in name and b[i-2:i] == b'\xff\x15', 'GOT')
            x, = [p for p in linked if linked[p] == 'hex']
        else:
            check(k == 4 and b[i-1] == 0xe8, 'PLT32')
            if 'write_time' in name:
                x = helper
            elif 'serialize_field' in name:
                x = fields[name]
            else:
                x, = [p for p in linked if linked[p] in name and
                      p not in ((0x57cf860, 0x57d00b0) if owned else (0x57cf5d0, 0x57cfd20, 0x57cdfd0, 0x57cee80))]
        struct.pack_into('<i', out, i, x-4-(a+i))
        events.append(f'{i:x}/{k}/{x:x}')
    return bytes(out), events


def field_map(t, rows):
    fields = {}
    for row in rows:
        if 'field_hash' not in row:
            continue
        options = []
        for va, key in [(0x5aadc20, None), (0x5aaea80, None), (0x5aaf290, None),
                        (0x5aaff60, None), (0x5aaf910, 'E'), (0x5aafe20, 'S')]:
            if key and key != row.get('key'):
                continue
            _, b = link.prior(t, link.TWAP if va in (0x5aadc20, 0x5aaea80) else link.WAVE, va)
            if sha(b) == row['field_hash']:
                options.append(va)
        va, = options
        fields[row['symbol']] = va
    check(len(fields) == 3, 'spec, E and S')
    return fields


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--objects', type=Path, nargs=2)
    args = parser.parse_args()
    t = link.Target()
    print('RE-006 #3915 TwapState', link.SHA, sys.version.split()[0], capstone.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-vV'], text=True).strip())
    if args.objects:
        first, second = args.objects
        check(first.resolve() != second.resolve(), 'distinct builds')
        compiled = extract(first)
        equal(compiled, extract(second))
    else:
        compiled = build()
        equal(compiled, build())
    linked = link.bindings(t)
    windows, comparisons = [], []
    blob, raw = bytearray(), bytearray()
    controls = 0
    path = HERE.relative_to(ROOT).as_posix()
    for a, label in zip(STARTS, ('owned', 'borrowed')):
        ref = t.code(a)
        name, b, rows, cie, fde = compiled[len(ref)]
        callers(t, a, a == STARTS[0])
        fields = field_map(t, rows)
        placed, events = place(t, a, b, rows, linked, fields)
        stats = link.byte_progress.compare(b, ref, rows)
        check(stats['relocation_qualified'], 'unplaced mismatch')
        equal(placed, ref)
        print(f'{a:#x}..{a+len(b):#x} {label} {stats["raw_equal_bytes"]}/{len(b)} '
              f'unplaced {sha(b)} placed {sha(placed)}')
        print('  RELA', *events)
        print('  time adapter lengths', [r['helper_size'] for r in rows if 'helper_size' in r])
        link.unwind(t, a, cie, fde)
        reject(equal, placed[:-1], ref)
        reject(equal, flip(placed, 0), ref)
        reject(place, t, a, b, rows[:-1], linked, fields)
        for r in rows:
            reject(equal, flip(placed, r['offset']), ref)
        controls += 7+len(rows)
        windows.append(dict(id=PREFIX+format(a, 'x'), target='node115', component='orderbook',
            label=f'TwapState MessagePack {label} Vec writer with Time newtype ({a:#x})',
            start=a, end=a+len(b), target_body_sha256=sha(ref), source_kind='first-party rebuild',
            boundary_basis='Complete #115 FDE and Rust 1.95.0 STT_FUNC, two outside callers, '
                           'placed using field bodies and external serializer call sites',
            source=dict(path=path+'/bodies.bin', encoding='binary', offset=len(blob),
                        body_sha256=sha(placed)), evidence=path+'/README.md', relocations=None))
        comparisons.append(dict(start=a, symbol=name, offset=len(raw), sha256=sha(b),
                                relocations=rows, fields=fields, raw=stats, placements=events,
                                cie=cie.hex(), fde=fde.hex()))
        blob.extend(placed)
        raw.extend(b)
    print(f'2 FDEs, {len(blob)} placed bytes, {controls} controls rejected')
    report = dict(target=dict(sha256=link.SHA, path='artifacts/node/115/hl-node'),
                  windows=windows, comparisons=comparisons)
    files = {'windows.json': (json.dumps(report, indent=2)+'\n').encode(),
             'unplaced.bin': raw, 'bodies.bin': blob}
    for f, data in files.items():
        if args.write:
            (HERE / f).write_bytes(data)
        equal((HERE / f).read_bytes(), data)
    if args.write:
        sys.path.insert(0, str(ITEMS / 'RE-006-node115-orderbook-fde-rebuild'))
        import register
        register.PACKET, register.PREFIX = path, PREFIX
        register.PINNED = (*files, 'README.md', 'time.rs', 'compare.py')
        register.main()
    else:
        shard = json.loads(link.SHARD.read_text(encoding="utf-8"))['windows']
        equal([w for w in shard if w['start'] in STARTS], windows)


if __name__ == '__main__':
    main()
