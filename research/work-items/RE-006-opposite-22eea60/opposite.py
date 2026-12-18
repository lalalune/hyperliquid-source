"""Static #115 top-order build and placement. No target or probe execution."""
import argparse
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
ITEMS = ROOT / 'research/work-items'
REL = 'research/work-items/RE-006-opposite-22eea60'
BASE = ITEMS / 'RE-006-node115-orderbook-fde-rebuild'
sys.path.insert(0, str(ITEMS / 'RE-006-best-price-22f6370'))
import prices

opt = prices.option
l, v, sha, check = opt.level, opt.v, opt.sha, opt.check
STEP, DROP = 0x2389af0, 0x2312360
PAIRS = {0x22f5f50: 0x22eea60, 0x22f5ff0: 0x22eef90}
FLAGS = ['rustc', '+1.95.0', '--edition=2021', '-O', '-Coverflow-checks=yes',
         '-Cembed-bitcode=yes', '-Cllvm-args=-inline-threshold=225']
MAIN = """fn main() {
    std::hint::black_box((book::topord::ob_top_orders_t22f5f50 as fn(&_) -> _,
                          book::topord::ob_top_orders_t22f5ff0 as fn(&_) -> _));
}"""


def source():
    src = (BASE / 'lib_jem.rs').read_text()
    check(sha(src.encode()) == '25a240e6c0b12024dfbc05b6efb9408dd3c6bafdb4bad5dfd4b1a5ee52077bf4', 'MIT input')

    def block(name):
        start = src.index(name)
        return src[start:src.index('\n}', start)+2]

    code = (src[src.index('pub mod jemalloc_shim'):src.index('/// Error envelope')]
            + block('pub enum SmallMap') + '\n' + block('pub mod topord'))
    code = code[:code.index('    /// Placeholder')] + code[code.index('    pub struct Pair'):]
    code = (code[:code.index('    #[repr(C)]\n    pub struct Level')] + '    use step::Level;\n'
            + code[code.index('    pub struct Sides'):])
    return (code.replace('Level<M>', 'Level').replace('Sides<M>', 'Sides')
            .replace('impl<M> Sides', 'impl Sides').replace("impl<'a, M> Iterator", "impl<'a> Iterator")
            .replace('large_next(t)', 'step::walk(t)'))


def build(units):
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as folder:
        p = Path(folder)
        (p / 'step.rs').write_bytes((HERE / 'step.rs').read_bytes())
        (p / 'book.rs').write_text(source())
        (p / 'main.rs').write_text(MAIN)
        lib = ['--crate-type=rlib', '-Crelocation-model=pie']
        flags = FLAGS + [f'-Ccodegen-units={units}', '--extern', 'step=libstep.rlib', '-L', 'dependency=.']
        for cmd in (FLAGS + ['-Ccodegen-units=2'] + lib + ['step.rs'],
                    flags + lib + ['book.rs'],
                    flags + ['--extern', 'book=libbook.rlib', '-Clto=thin', '-Csave-temps',
                             '--emit=obj,link', '-Clinker=true', 'main.rs']):
            subprocess.run(cmd, cwd=p, check=True)
        result = {}
        needles = {STEP: '4walk17', DROP: 'drop_in_place$LT$book..topord..BookOrder'}
        needles.update({a: f't{a:x}17' for a in [*PAIRS, *PAIRS.values()]})
        for path in [*p.glob('main.book.*rcgu.o'), *p.glob('main.step.*rcgu.o')]:
            elf = v.ELFFile(io.BytesIO(path.read_bytes()))
            st = elf.get_section_by_name('.symtab')
            for sym in st.iter_symbols():
                if sym['st_info']['type'] != 'STT_FUNC':
                    continue
                for a, needle in needles.items():
                    if needle not in sym.name:
                        continue
                    idx = sym['st_shndx']
                    sec = elf.get_section(idx)
                    check(a not in result and sec.name == '.text.' + sym.name and
                          sym['st_value'] == 0 and sym['st_size'] == len(sec.data()), 'symbol extent')
                    if a == DROP:
                        obj = prices.extract(elf, st, idx, sec)
                        obj.update(lsda='', symbol=sec.name)
                    else:
                        obj = opt.extract(elf, idx, sec)
                    result[a] = obj
        check(result.keys() == needles.keys(), 'missing symbol')
        return result


GOT = {'_rjem_malloc': (0x64df480, 0x6355830), '_rjem_sdallocx': (0x64df4a0, 0x635de30),
       '13unwrap_failed': (0x64df830, 0x1680c10), '12handle_error': (0x64df498, 0x141e264)}
# Probe coordinates mapped by the unwrap expression. Target source coordinates
# are observations, not recovered by compiling the shorter standalone source.
BOOK = {(138, 66): (0x642d398, 1148, 79), (139, 34): (0x642d3b0, 1149, 54),
        (139, 44): (0x642d3c8, 1149, 64)}
NAV = {(534, 47): 0x642fbc0, (161, 36): 0x642e318}


def location(f):
    data = bytes.fromhex(f['data'])
    path = f['path'].encode()
    n, line, col = struct.unpack('<8xQII', data)
    check(n == len(path) and data[:8] == bytes(8), 'location layout')
    if path == b'book.rs':
        dest, line, col = BOOK[line, col]
        path = b'l1/src/book/book/mod.rs'
        data = struct.pack('<8xQII', len(path), line, col)
    else:
        check(path.endswith(b'/alloc/src/collections/btree/navigate.rs'), 'file')
        dest = NAV[line, col]
    check(v.data('.rodata', l.relative[dest], len(path)) == path and
          v.data('.data.rel.ro', dest, 24) == data, 'location')
    print(f'  {dest:#x} -> {l.relative[dest]:#x}', path.decode(), line, col)
    return dest


def unwind(a, obj):
    p = v.index[a]
    target = v.data('.eh_frame', p, l.word(v.data('.eh_frame', p, 4), 0)+4)
    c = p+4-l.word(target, 4)
    table = v.fde(a)[1]
    cie, frame, lsda = [bytearray.fromhex(obj[k]) for k in ('cie', 'frame', 'lsda')]
    check(bool(table) == bool(lsda), 'augmentation')
    if table:
        slot = 0x64efa28
        check(l.relative[slot] == 0x5cad7b0, 'personality')
        struct.pack_into('<i', cie, 19, slot-c-19)
        struct.pack_into('<i', frame, 17, table-p-17)
        check(lsda == v.data('.gcc_except_table', table, len(lsda)), 'LSDA')
    check(cie == v.data('.eh_frame', c, len(cie)), 'CIE')
    struct.pack_into('<Ii', frame, 4, p+4-c, a-p-8)
    extra = 4 if a == 0x22eef90 else 0
    check(l.word(frame, 0) == len(frame)-4 and frame[4:] == target[4:] + bytes(extra), 'CFI')
    print(f'  CIE {c:#x} FDE {p:#x} {frame.hex()} extra padding {extra} LSDA {hex(table or 0)} {lsda.hex() or 0}')


def place(a, obj, links):
    b = bytearray.fromhex(obj['body'])
    print(f'{a:#x}..{a+len(b):#x}', obj['symbol'])
    for f in obj['fields']:
        i, k, name = f['offset'], f['kind'], f['symbol'].removeprefix('.text.')
        check(f['addend'] == -4 and b[i:i+4] == bytes(4), 'addend')
        if k == 4:
            check(b[i-1] == 0xe8, 'PLT32')
            dest = links[name]
        elif k == 9:
            check(b[i-2:i] in (b'\xff\x15', b'\xff\x25', b'\x8b\x3d'), 'GOTPCREL')
            if name == 'memcpy':
                dest = 0x64df508
            else:
                (dest, endpoint), = [value for key, value in GOT.items() if name.endswith(key)]
                check(v.slots[dest] == endpoint, 'GOT binding')
            check(v.data('.got', dest, 8) == bytes(8), 'slot')
        else:
            check(k == 2 and b[i-3:i] == b'\x48\x8d\x3d', 'PC32')
            dest = location(f)
        print(f'  +{i:#x} type {k} {name} S={dest:#x} A=-4')
        struct.pack_into('<i', b, i, dest-4-a-i)
    return bytes(b)


def verify(one, two):
    v.image = (ROOT / l.TARGET).read_bytes()
    check(sha(v.image) == v.SHA, 'node digest')
    print('RE-006 #3915 node115', v.SHA, 'capstone', v.cs.__version__, 'pyelftools', v.elftools.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip(), *FLAGS[2:])
    print('step.rs', sha((HERE/'step.rs').read_bytes()), 'book.rs', sha(source().encode()))
    v.index = v.unwind_index()
    v.slots, v.resume = v.bindings()
    rela = list(struct.iter_unpack('<QQq', v.section('.rela.dyn').data()))
    l.relative = {a: d for a, i, d in rela if i == 8}
    info, = [i for a, i, d in rela if a == 0x64df508 and not d]
    check(info & 0xffffffff == 6 and v.section('.dynsym').get_symbol(info >> 32).name == 'memcpy'
          and v.resume == 0x63f0a50, 'imports')
    print('memcpy GLOB_DAT 0x64df508, _Unwind_Resume PLT', hex(v.resume))
    for name, (slot, dest) in GOT.items():
        print(name, hex(slot), '->', hex(dest))
    for a in [*PAIRS.values(), DROP]:
        sizes = [len(o[a]['body'])//2 for o in (one, two)]
        check(sizes == ([60, 65] if a == DROP else [1316, 1312]), 'control size')
        bad = one if a == DROP else two
        print(f'{a:#x} units 1/2', sizes, 'control', sha(bytes.fromhex(bad[a]['body'])))
        v.reject('extent', lambda: l.compare(a, bytes.fromhex(bad[a]['body']), []))
    pool = dict(one)
    pool[DROP] = two[DROP]
    links = {o['symbol'].removeprefix('.text.'): a for a, o in pool.items()}
    links['_Unwind_Resume'] = v.resume
    check(len(links) == 7 and one[DROP]['symbol'] == two[DROP]['symbol'], 'distinct functions')
    for a, reader in PAIRS.items():
        ins = l.code(a)
        for offset in (0x17, 0x2c):
            v.expect(ins, offset, f'call {reader:#x}')
        v.expect(ins, 0x8a, f'call {DROP:#x}')
        v.expect(l.code(reader), 0x144, f'call {STEP:#x}')
        check(one[a]['body'] == two[a]['body'], 'pair across builds')
    blob, offsets = bytearray(), {}
    for a, obj in sorted(pool.items()):
        raw = bytes.fromhex(obj['body'])
        out = place(a, obj, links)
        ref = l.compare(a, out, [])
        diff = [i for i, (x, y) in enumerate(zip(raw, ref)) if x != y]
        print('  raw', sha(raw), 'placed', sha(out), 'different offsets', diff)
        unwind(a, obj)
        for f in obj['fields']:
            v.reject('text', lambda: l.compare(a, prices.flip(out, f['offset']), []))
        v.reject('text', lambda: l.compare(a, prices.flip(out, 0), []))
        v.reject('extent', lambda: l.compare(a, out[:-1], []))
        for field, error in [('frame', 'CFI'), ('lsda', 'LSDA')]:
            if obj[field]:
                corrupt = dict(obj)
                corrupt[field] = prices.flip(bytes.fromhex(obj[field]), len(obj[field])//2 - 1).hex()
                v.reject(error, lambda: unwind(a, corrupt))
        if a in PAIRS:
            wrong = next(r for r in PAIRS.values() if r != PAIRS[a])
            i = obj['fields'][0]['offset']
            bad = bytearray(out)
            struct.pack_into('<i', bad, i, wrong-a-i-4)
            v.reject('text', lambda: l.compare(a, bad, []))
        if a not in (STEP, DROP):
            offsets[a] = len(blob)
            blob.extend(out)
    print('four first-party FDEs', len(blob), 'bytes, two helper confirmations only')
    return bytes(blob), offsets


def registry(pool, blob, offsets, register):
    previous = json.loads((BASE/'windows.json').read_bytes())
    originals = {w['start']: w for w in previous['windows']}
    changes = {}
    for row in json.loads(prices.SHARD.read_bytes())['windows']:
        a = row['start']
        if a not in offsets:
            continue
        old = originals[a]
        raw = bytes.fromhex(pool[a]['body'])
        fields = [dict(offset=f['offset'], kind=f['kind'], width=4, addend=f['addend'])
                  for f in pool[a]['fields']]
        pointer = old['relocations']['pointer']
        check(old['component'] == 'orderbook' and sha(raw) == old['source']['body_sha256']
              and previous[pointer[0]][pointer[1]] == fields and old['end'] == a+len(raw),
              'prior comparison')
        placed = blob[offsets[a]:offsets[a]+len(raw)]
        check(sha(placed) == old['target_body_sha256'], 'placed hash')
        src = dict(path=REL+'/placed.bin', encoding='binary', offset=offsets[a], body_sha256=sha(placed))
        new = dict(old, source=src, evidence=REL+'/README.md', relocations=None, prior_candidate=old,
                   boundary_basis='Complete #115 FDE, rustc 1.95.0 opposite-side order readers and '
                                  'pair callers with tree step, GOT, panic locations and cleanup placed')
        check(row == new or row == old, 'unexpected prior candidate')
        changes[row['id']] = new
    check(len(changes) == 4, 'four replacements')
    if register:
        check(HERE == ROOT/REL, 'packet directory')
        io_api = prices.byte_windows_io
        pins = json.loads((ROOT/io_api.REGISTRY).read_bytes())['evidence_sha256']
        for name in ('README.md', 'step.rs', 'opposite.py', 'placed.bin', 'offline.log'):
            pins[f'{REL}/{name}'] = sha((HERE/name).read_bytes())
        io_api.replace_windows(ROOT, changes, pins)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--generate', action='store_true')
    modes.add_argument('--register', action='store_true')
    args = parser.parse_args()
    one, two = build(1), build(2)
    check(one == build(1) and two == build(2), 'unstable builds')
    with (ROOT/l.TARGET).open('rb') as stream:
        v.elf = v.ELFFile(stream)
        blob, offsets = verify(one, two)
    if args.generate:
        (HERE/'placed.bin').write_bytes(blob)
    check(blob == (HERE/'placed.bin').read_bytes(), 'placed bodies')
    registry(one, blob, offsets, args.register)
