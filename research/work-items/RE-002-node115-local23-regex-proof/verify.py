"""Offline #115 batch ABI and build-side regex probe. Run from repository root."""
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import tomllib

DB = Path('src/node115-db')
V = DB / 'vendor'
SYS = V / 'librocksdb-sys-0.11.0+8.1.1'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def need(ok, label):
    if not ok:
        raise ValueError(label)


def filter_probe():
    lock = tomllib.loads((DB / 'rocksdb-checkpoint/Cargo.lock').read_text())
    deps = {p['name']: p for p in lock['package']}
    need('bindgen' in deps['librocksdb-sys']['dependencies'] and
         'regex' in deps['bindgen']['dependencies'], 'host chain')
    build = (SYS / 'build.rs').read_text()
    pattern, = re.findall(r'\.blocklist_type\("([^"]+)"\)', build)
    need(pattern == 'max_align_t', 'blocklist')
    bindings = (SYS / 'bindings-x86_64-unknown-linux-gnu.rs').read_text()
    need('pub struct rocksdb_writebatch_t {' in bindings and
         'pub fn rocksdb_writebatch_count(arg1: *mut rocksdb_writebatch_t) -> libc::c_int;'
         in bindings and 'max_align_t' not in bindings, 'generated surface')
    # Direct rustc builds avoid registry access and build scripts.
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        out = Path(tmp)
        common = ['rustc', '+1.95.0', '--edition=2021', '--cap-lints=allow',
                  '-L', f'dependency={out}']
        externs = []
        for name in ('regex-syntax', 'regex-automata', 'regex'):
            root = V / (name + '-' + deps[name]['version'])
            manifest = tomllib.loads((root / 'Cargo.toml').read_text())
            features = {'std', 'unicode'}
            features.update(x for x in manifest['features']['unicode'] if '/' not in x)
            if name == 'regex-automata':
                features.update(['alloc', 'syntax', 'meta', 'nfa-pikevm', 'nfa-thompson'])
            cfg = [s for x in sorted(features) for s in ('--cfg', f'feature="{x}"')]
            crate = name.replace('-', '_')
            lib = out / f'lib{crate}.rlib'
            subprocess.run(common + ['--crate-type=rlib', '--crate-name', crate,
                           root / 'src/lib.rs', '-o', lib] + cfg + externs, check=True)
            externs.extend(['--extern', f'{crate}={lib}'])
        exe = out / 'filter'
        subprocess.run(common + [Path(__file__).with_name('filter.rs'), '-o', exe]
                       + externs, check=True)
        print(subprocess.check_output([exe, pattern], text=True), end='')


def call_sites(data):
    pos = 2

    def uleb():
        nonlocal pos
        value = 0
        for shift in range(0, 64, 7):
            byte = data[pos]
            pos += 1
            value |= (byte & 127) << shift
            if byte < 128:
                return value
        raise ValueError('ULEB overflow')

    need(data[0] == 255 and data[1] in (255, 155), 'LSDA header')
    if data[1] != 255:
        uleb()
    need(data[pos] == 1, 'call site encoding')
    pos += 1
    end = uleb() + pos
    rows = []
    while pos < end:
        start, size, pad, action = [uleb() for _ in range(4)]
        rows.append((start, start + size, pad, action))
    need(pos == end, 'table length')
    return rows, end


def transition(data, base, count, write, destroy, pad):
    rows, length = call_sites(data)
    index, = [i for i, (a, b, _, _) in enumerate(rows) if a <= count-base < b]
    start, end, landing, action = rows[index]
    before = rows[index-1]
    need(index > 0 and before[1:] == (start, pad-base, 0), 'preceding cleanup')
    need((landing, action) == (0, 0) and count < write < destroy < base+end,
         'count range')
    return base+before[0], base+start, base+end, length


def target():
    from elftools.elf.elffile import ELFFile
    with Path('artifacts/node/115/hl-node').open('rb') as f:
        raw = f.read()
        need(sha256(raw).hexdigest() == SHA, 'target')
        print('node115', SHA, 'lowercase regex occurrences', raw.count(b'regex'))
        elf = ELFFile(f)
        sections = [elf.get_section_by_name(n) for n in
                    ('.text', '.eh_frame', '.gcc_except_table', '.plt')]
        symbols = elf.get_section_by_name('.dynsym')
        jumps = {r['r_offset']: symbols.get_symbol(r['r_info_sym']).name
                 for r in elf.get_section_by_name('.rela.plt').iter_relocations()
                 if r['r_info_type'] == 7}
        rel = elf.get_section_by_name('.rela.dyn').data()
    slots = {a: t for a, i, t in struct.iter_unpack('<QQq', rel) if i == 8}

    def get(a, n):
        s, = [s for s in sections if s['sh_addr'] <= a and
              a+n <= s['sh_addr'] + s['sh_size']]
        p = a - s['sh_addr'] + s['sh_offset']
        return raw[p:p+n]

    def i32(a):
        return struct.unpack('<i', get(a, 4))[0]

    def indirect(a, dest):
        slot = a+6+i32(a+2)
        need(get(a, 2) == b'\xff\x15' and slots[slot] == dest, 'relative slot')
        print(f'  {a:x} {get(a,6).hex()} slot={slot:x} -> {dest:x}')

    def direct(a, dest, op=0xe8):
        need(get(a, 1)[0] == op and a+5+i32(a+1) == dest, 'rel32')

    for stub, suffix in [(0x63f0f50, '7reserveEm'), (0x63f0ff0, '6resizeEmc'),
                         (0x63f0a50, '_Unwind_Resume')]:
        slot = stub+6+i32(stub+2)
        need(get(stub, 2).hex() == 'ff25' and jumps[slot].endswith(suffix), 'PLT')
        print(f'PLT {stub:x} slot={slot:x}', jumps[slot])

    wanted = {0x5d34a00, 0x5d34a40, 0x5d3a910, 0x5fbb010, 0x5fbb000,
              0x5fb9f90, 0x5d34410}
    for shard in ('01', '02'):
        path = Path(f'research/byte-windows/dep-native-libraries-{shard}.json')
        for w in json.loads(path.read_bytes())['windows']:
            a = w['start']
            if a not in wanted:
                continue
            src = w['source']
            with Path(src['path']).open('rb') as f:
                f.seek(src['offset'])
                ref = f.read(src['length'])
            body = get(a, w['end']-a)
            h = sha256(body).hexdigest()
            need(h == w['target_body_sha256'] and
                 sha256(ref).hexdigest() == src['body_sha256'], 'body hashes')
            need(body == ref, 'unmasked comparison')
            print(f'{a:x} {w["label"].split()[-1]} bytes={len(body)} diff=0 both={h}')
            wanted.remove(a)
    need(not wanted, 'missing reference')
    direct(0x5d34a23, 0x5fb9f90)
    direct(0x5fba099, 0x63f0f50)
    direct(0x5fba0a8, 0x63f0ff0)
    direct(0x5d34a44, 0x5fbb010, 0xe9)
    direct(0x5fbb014, 0x5fbb000, 0xe9)
    for a, n in [(0x5d34a00, 40), (0x5fb9fb2, 4), (0x5fb9fe9, 19),
                 (0x5fba083, 42), (0x5d34a40, 9), (0x5fbb010, 9), (0x5fbb000, 12)]:
        print(f'{a:x}', get(a,n).hex())
    indirect(0x3d5ebe0, 0x5d34410)
    need(get(0x3d5ebae,3).hex() == '4989d5' and get(0x3d5ebdd,3).hex() == '4c89ea',
         'adapter batch')
    print('adapter', get(0x3d5ebae, 3).hex(), get(0x3d5ebdd, 3).hex())
    for fde, create, count, write, destroy, pad, drop in [
        (0x125b644, 0x3d4c31f, 0x3d4c3c0, 0x3d4c3da, 0x3d4c3fb, 0x3d4c40b, 0x3d4c41b),
        (0x125b680, 0x3d4c457, 0x3d4c5fb, 0x3d4c613, 0x3d4c633, 0x3d4c64b, 0x3d4c651),
        (0x125b6d4, 0x3d4c6af, 0x3d4c73d, 0x3d4c757, 0x3d4c778, 0x3d4c788, 0x3d4c798),
    ]:
        cie = fde+4-i32(fde+4)
        need(get(cie+8,17).hex() == '017a504c5200017810079b11244b051b1b'
             and get(fde+16,1) == b'\x04', 'CIE/FDE encoding')
        base = fde+8+i32(fde+8)
        limit = base+i32(fde+12)
        lsda = fde+17+i32(fde+17)
        data = get(lsda, 64)
        args = base, count, write, destroy, pad
        prev, split, end, size = transition(data, *args)
        need(base <= create < prev < split <= count-3 and end <= limit
             and destroy+6 <= pad < drop < limit, 'placement')
        print(f'FDE {fde:x} [{base:x},{limit:x}) LSDA {lsda:x}', data[:size].hex())
        print(f'  [{prev:x},{split:x}) cleanup={pad:x} [{split:x},{end:x}) pad=0')
        import capstone
        decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        decoder.detail = True
        insns = list(decoder.disasm(get(base, limit-base), base))
        starts = {i.address for i in insns}
        need({create, count, write, destroy, pad, drop, split, prev} <= starts
             and sum(i.size for i in insns) == limit-base, 'instruction boundaries')
        for ins in insns:
            if create+9 <= ins.address < destroy:
                writes = {ins.reg_name(r) for r in ins.regs_access()[1]}
                need(not writes.intersection({'rbx','ebx','bx','bl','bh'}), 'batch clobber')
        indirect(create, 0x5d34a00)
        need(get(create+6,3).hex() == '4889c3', 'save batch')
        indirect(count, 0x5d34a40)
        need(get(count+6,3).hex() == '85c074' and
             count+10+get(count+9,1)[0] == destroy-3, 'eax zero edge')
        need(get(write-3,3).hex() == '4889da', 'forward batch')
        direct(write, 0x3d5eba0)
        print('  gate', get(count-3, write+8-count).hex(), 'pad', get(pad,drop+14-pad).hex())
        for call in (count, destroy, drop):
            need(get(call-3,3).hex() == '4889df', 'batch argument')
        for call in (destroy, drop):
            indirect(call, 0x5d3a910)
        direct(drop+9, 0x63f0a50)
        if fde == 0x125b680:
            # Change the previous landing pad by one, retaining its ULEB width.
            bad = data.replace(bytes.fromhex('ae030a8b04'), bytes.fromhex('ae030a8a04'))
            try:
                transition(bad, *args)
            except ValueError as err:
                need(str(err) == 'preceding cleanup', 'unexpected rejection')
                print('  corrupt landing 3d4c64b -> 3d4c64a rejected:', err)
            else:
                raise ValueError('accepted bad landing')


if __name__ == '__main__':
    target()
    filter_probe()
