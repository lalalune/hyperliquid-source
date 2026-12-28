"""Static node #115 RE-006 heap element writer comparison."""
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

STARTS = (0x5a0f9e0, 0x5a0fb90)
PREFIX = 'node115-twap-heap-slice-'
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def compile_writer(tmp, jobs=4):
    model = tmp / 'model/harness'
    shutil.copytree(link.TWAP / 'harness', model)
    manifest = model / 'Cargo.toml'
    manifest.write_text(manifest.read_text(encoding="utf-8").replace('../../RE-012-', f'{ITEMS}/RE-012-'), encoding="utf-8")
    rs = model / 'src/twap.rs'
    needle = '#[derive(Serialize)]\npub struct Time(pub chrono::NaiveDateTime);'
    check(rs.read_text(encoding="utf-8").count(needle) == 1, 'source revision')
    time = (ITEMS / 'RE-006-i3915-twap-time/time.rs').read_text(encoding="utf-8")
    rs.write_text(rs.read_text(encoding="utf-8").replace(needle, time)+'\n'+(HERE / 'heap.rs').read_text(encoding="utf-8"), encoding="utf-8")
    main = model / 'src/main.rs'
    main.write_text(main.read_text(encoding="utf-8").replace('fn main() {', '''fn main() {
    black_box(f::<Vec<NamedTime>> as fn(&_) -> _);
    black_box(f::<Vec<RunningSlice>> as fn(&_) -> _);'''), encoding="utf-8")
    subprocess.run(['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked',
                    '-j', str(jobs), '--bin', 'named', '--manifest-path', str(model / 'Cargo.toml'),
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
            if ('RunningSlice' not in s.name or '9serialize17h' not in s.name or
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
                    check(source.name.startswith('.rodata'), 'key')
                    pos = sym['st_value']
                    literal = source.data()[pos:pos+sym['st_size']]
                    equal(len(literal), sym['st_size'])
                    row['literal'] = literal.decode()
                else:
                    row['symbol'] = name
                rows.append(row)
            frame = obj.get_section_by_name('.eh_frame').data()
            pc, = [r['r_offset'] for r in obj.get_section_by_name('.rela.eh_frame').iter_relocations()
                   if r['r_info_type'] == 2 and r['r_addend'] == 0 and
                   st.get_symbol(r['r_info_sym'])['st_shndx'] == ix]
            c = pc-4-word(frame, pc-4)
            check(word(frame, pc) == 0 and word(frame, pc+4) == len(b), 'object FDE')
            out[len(b)] = (s.name, b, rows, frame[c:c+4+word(frame, c)],
                           frame[pc-8:pc-4+word(frame, pc-8)])
    check(sorted(out) == [423, 777], 'heap bodies')
    for _, _, rows, _, _ in out.values():
        row, = [r for r in rows if 'write_time' in r.get('symbol', '')]
        row['helper_size'] = helpers[row['symbol']]
    return out


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        compile_writer(Path(tmp))
        return extract(Path(tmp))


sys.path.insert(0, str(ITEMS / 'RE-006-i3915-twap-time'))
from compare import time_link


def callers(t, a, owned):
    for start in (0x52de380, 0x527c270):
        offsets = [pc-start for pc, n, op, arg in CS.disasm_lite(t.code(start), start)
                   if n == 5 and op == 'call' and arg == hex(a)]
        # Both collector loops advance by 40, including the buffered path.
        if not owned:
            instructions = {ins.address-start: ins.bytes.hex() for ins in CS.disasm(t.code(start), start)}
            for site, expected in [(0x21, '488d04d500000000'), (0x29, '488d2c80'),
                                   (0x10c, '4983c428'), (0x253, '4983c628')]:
                equal(instructions[site], expected)
                print(f'stride {start+site:#x} {instructions[site]}')
        sites = [0xc8, 0xf9, 0x1fd, 0x22b]
        equal(offsets, (sites if owned else []) if start == 0x527c270 else
              (sites[-1:] if owned else sites[:3]))
        print(f'caller {start:#x}..{start+len(t.code(start)):#x} -> {a:#x}', offsets)


def place(t, a, b, rows, linked):
    owned = a == STARTS[1]
    check(len(b) == (777 if owned else 423) and len(rows) == (12 if owned else 13), 'bounds')
    time, helper = time_link(t, owned)
    base, data = t.sections['.rodata']
    pool = {b'Time': time}
    for key, context in [(b'user', b'basehttpuserstarPath'),
                         (b'next_slice_time', b'stoppednext_slice_timetwap_idTrailingStop'),
                         (b'twap_id', b'stoppednext_slice_timetwap_idTrailingStop')]:
        equal(data.count(context), 1)
        pool[key] = base+data.index(context)+context.index(key)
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
            else:
                x, = [p for p in linked if linked[p] in name and
                      p not in ((0x57cf860, 0x57d00b0) if owned else (0x57cf5d0, 0x57cfd20, 0x57cdfd0, 0x57cee80))]
        struct.pack_into('<i', out, i, x-4-(a+i))
        events.append(f'{i:x}/{k}/{x:x}')
    return bytes(out), events


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--objects', type=Path, nargs=2)
    args = parser.parse_args()
    t = link.Target()
    print('RE-006 #3915 RunningSlice', link.SHA, sys.version.split()[0], capstone.__version__)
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
    for a, label in zip(STARTS, ('borrowed', 'owned')):
        ref = t.code(a)
        name, b, rows, cie, fde = compiled[len(ref)]
        callers(t, a, a == STARTS[1])
        placed, events = place(t, a, b, rows, linked)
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
        reject(place, t, a, b, rows[:-1], linked)
        for r in rows:
            reject(equal, flip(placed, r['offset']), ref)
        controls += 7+len(rows)
        windows.append(dict(id=PREFIX+format(a, 'x'), target='node115', component='orderbook',
            label=f'RunningSlice MessagePack {label} Vec writer with Time newtype ({a:#x})',
            start=a, end=a+len(b), target_body_sha256=sha(ref), source_kind='first-party rebuild',
            boundary_basis='Complete #115 FDE and Rust 1.95.0 STT_FUNC, collector calls, '
                           'placed using literal pools and outside serializer calls',
            source=dict(path=path+'/bodies.bin', encoding='binary', offset=len(blob),
                        body_sha256=sha(placed)), evidence=path+'/README.md', relocations=None))
        comparisons.append(dict(start=a, symbol=name, offset=len(raw), sha256=sha(b),
                                relocations=rows, raw=stats, placements=events,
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
        register.PINNED = (*files, 'README.md', 'heap.rs', 'heap.py')
        register.main()
    else:
        shard = json.loads(link.SHARD.read_text(encoding="utf-8"))['windows']
        equal([w for w in shard if w['start'] in STARTS], windows)


if __name__ == '__main__':
    main()
