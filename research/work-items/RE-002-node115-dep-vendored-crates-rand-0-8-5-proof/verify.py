"""Offline static RE-002 replay. Run from the checkout with Python 3."""
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import tarfile
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
ROOT = ITEMS.parents[1]
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
INV = ITEMS / 'RE-002-node115-vendor-inventory'
VENDOR = '/home/ubuntu/hl/code_Mainnet/z_vendor'
SHUFFLE, RANGE = 0x57e91c0, 0x5a8a1d0
PEER, WIDE, CALLER = 0x5a8a610, 0x5a8a350, 0x4e37090
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def digest(data):
    return hashlib.sha256(data).hexdigest()


def load(path):
    return json.loads(path.read_bytes())


def check(value, reason):
    if not value:
        raise ValueError(reason)


def build(out):
    cargo = ['cargo', '+1.95.0']
    cwd = HERE / 'probe'
    rust = subprocess.check_output(['rustc', '+1.95.0', '-Vv'], text=True)
    check('59807616e1fa2540724bfbac14d7976d7e4a3860' in rust and
          'host: x86_64-unknown-linux-gnu' in rust, 'compiler')
    print(rust.splitlines()[0], 'capstone', cs.__version__, 'pyelftools', elftools.__version__)
    meta = json.loads(subprocess.check_output(cargo + [
        'metadata', '--format-version=1', '--offline', '--locked',
        '--filter-platform=x86_64-unknown-linux-gnu'], cwd=cwd))
    pkg, = [p for p in meta['packages'] if p['name'] == 'rand']
    src = Path(pkg['manifest_path']).parent
    check(src.name == 'rand-0.8.5', 'version')
    archive = src.parents[2] / 'cache' / src.parent.name / (src.name + '.crate')
    pin = load(INV / 'archive-checksums.json')[src.name]
    check(digest(archive.read_bytes()) == pin, 'archive')
    with tarfile.open(archive) as tar:
        files = [m for m in tar if m.isfile() and m.name.startswith(src.name + '/src/')]
        check(files and all(tar.extractfile(m).read() == (src.parent / m.name).read_bytes()
                            for m in files), 'registry source')
        print('archive src files verified', len(files))
    print('rand archive', pin, 'probe lock', digest((cwd / 'Cargo.lock').read_bytes()))
    env = dict(os.environ, RUSTFLAGS=f'--remap-path-prefix={src.parent}={VENDOR}')
    subprocess.run(cargo + ['rustc', '--quiet', '--offline', '--locked', '-j2',
                            '--release', '--lib', '--target-dir', out, '--', '-Csave-temps'],
                   cwd=cwd, env=env, check=True)
    objects = {}
    for file in sorted((Path(out) / 'release/deps').glob('rand_shuffle16.rand_shuffle16.*.rcgu.o')):
        obj = ELFFile(io.BytesIO(file.read_bytes()))
        for sym in obj.get_section_by_name('.symtab').iter_symbols():
            if sym['st_size'] and ('7shuffle17h' in sym.name or '9gen_range17h' in sym.name):
                objects[sym.name] = obj, obj.get_section(sym['st_shndx'])
    shuffle, = [n for n in objects if '7shuffle17h' in n]
    callee, = [n for _, _, n in relocs(*objects[shuffle]) if '9gen_range17h' in n]
    return {SHUFFLE: (shuffle, *objects[shuffle]), RANGE: (callee, *objects[callee])}


def relocs(obj, sec):
    rs = obj.get_section_by_name('.rela' + sec.name)
    table = obj.get_section(rs['sh_link'])
    for r in rs.iter_relocations():
        sym = table.get_symbol(r['r_info_sym'])
        yield r, sym, sym.name or obj.get_section(sym['st_shndx']).name


def provenance(blob):
    inv = load(INV / 'inventory.json')
    prov = load(ITEMS / 'RE-002-build-provenance/provenance-115.json')
    check(digest(blob) == SHA == prov['sha256'] == inv['target']['sha256'], 'node digest')
    row, = [r for r in inv['vendored'] if r['directory'] == 'rand-0.8.5']
    fact, = [r['evidence'] for r in prov['facts'] if r.get('value') == {
        'dir': 'rand-0.8.5', 'version_in_path': '0.8.5'}]
    prefix = b'z_vendor/rand-0.8.5/'
    check(blob.find(prefix) == int(fact['file_offset'], 16) and
          blob.count(prefix) == fact['occurrences'] == len(row['source_files']) == 4, 'vendor')
    print('node', SHA, 'z_forks/rand/ hits', blob.count(b'z_forks/rand/'))
    for path in row['source_files']:
        name = prefix + path.encode()
        check(blob.count(name) == 1, 'file path')
        print(hex(blob.index(name)), path)


def decode(data, va):
    ins = {i.address: i for i in md.disasm(data, va)}
    check(sum(i.size for i in ins.values()) == len(data), 'decode')
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP):
            check(i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in ins, 'branch')
    return ins


def rip(i):
    op, = [o for o in i.operands if o.type == cs.CS_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP]
    return i.address + i.size + op.mem.disp


def anchors(read, body, relative, data, windows):
    # No operand from either function under comparison supplies a destination.
    caller = decode(body(CALLER), CALLER)
    call = caller[0x4e370d6]
    check(call.mnemonic == 'call' and call.operands[0].imm == SHUFFLE, 'Vec caller')
    init = caller[0x4e37111]
    check(init.mnemonic == 'call' and init.operands[0].imm == 0x5bb9340, 'init call')
    print(hex(init.address), init.mnemonic, init.op_str)
    print(hex(call.address), call.mnemonic, call.op_str)
    peer = decode(body(PEER), PEER)
    counters = {rip(peer[a]) for a in (0x5a8a69f, 0x5a8a72d, 0x5a8a770)}
    counter, = counters
    check(counter == 0x64fff30, 'rand-link BSS')
    higher = decode(body(WIDE), WIDE)
    msg, rng = (rip(higher[a]) for a in (0x5a8a5c3, 0x5a8a5ca))
    check(rng + 24 == rip(peer[0x5a8a858]) == rip(peer[0x5a8a86b]), 'peer Location')
    anchor, = [r for r in data if 'node/src/consensus/network.rs:191:17' in r['label']]
    seq = anchor['end']
    check(read(relative[anchor['start']], 29) == b'node/src/consensus/network.rs', 'anchor')
    check(relative[seq] == relative[rng+24], 'shared seq path')
    print('peer anchors', 'counter', hex(counter), 'message', hex(msg),
          'rng', hex(rng), 'seq', hex(seq), 'peer seq', hex(rng+24))
    dest = {'FORK_COUNTER': counter}
    for tag, va in [('reseed_and_generate', 0x5bb9850), ('refill_wide', 0x5bba800),
                    ('18panic_bounds_check', 0x1680cbf), ('9panicking5panic', 0x1680e60)]:
        w = windows[va]
        check(tag in w['label'] and digest(body(va)) == w['target_body_sha256'], 'helper')
        slot, = [k for k, v in relative.items() if v == va]
        dest[tag] = slot
        print(tag, hex(slot), 'RELATIVE', hex(va), w['id'], w['target_body_sha256'])
    return dest, msg, {SHUFFLE: seq, RANGE: rng}


def data_target(obj, sym, loc, msg, read, relative, blob):
    sec = obj.get_section(sym['st_shndx'])
    raw = sec.data()
    if raw == b'cannot sample empty range':
        check(blob.count(raw) == 2 and read(msg, len(raw)) == raw, 'message')
        return msg
    (r, path, _), = relocs(obj, sec)
    check((r['r_offset'], r['r_info_type'], r['r_addend']) == (0, 1, 0), 'path relocation')
    name = obj.get_section(path['st_shndx']).data()
    check(len(raw) == 24 and raw[:8] == bytes(8) and raw[8:] == read(loc+8, 16)
          and len(name)-1 == int.from_bytes(raw[8:16], 'little')
          and name.endswith(b"\0") and read(relative[loc], len(name)) == name, 'Location')
    print('Location', hex(loc), raw.hex(), 'R_X86_64_64', hex(relative[loc]), name[:-1].decode())
    return loc


def unwind(obj, sec, va, row, read):
    eh = obj.get_section_by_name('.eh_frame')
    r, = [r for r, _, name in relocs(obj, eh) if name == sec.name]
    off = r['r_offset'] - 8
    check((r['r_info_type'], r['r_addend'], off) == (2, 0, 24), 'unwind relocation')
    cie, fde = (int(row[k], 16) for k in ('cie_va', 'fde_va'))
    check(eh.data()[:off] == read(cie, off), 'CIE')
    size = struct.unpack_from('<I', eh.data(), off)[0] + 4
    raw = eh.data()[off:off+size]
    check(raw[4:12] == struct.pack('<II', off+4, 0), 'object CIE')
    # Terminal CGU alignment contributes four DW_CFA_nop bytes in shuffle.
    pad = 4 if va == SHUFFLE else 0
    check(size == 76+pad and raw[76:] == bytes(pad), 'CFI padding')
    header = struct.pack('<IIi', 72, fde+4-cie, va-fde-8)
    check(header + raw[12:76] == read(fde, 76), 'FDE')
    print('FDE', hex(fde), 'CIE', hex(cie), 'PC32 +8 A=0 pad', pad, 'raw', raw.hex())


def compare(raw, actual, fields):
    covered = set()
    for off, value in fields:
        check(actual[off:off+4] == struct.pack('<i', value), 'relocation')
        covered.update(range(off, off+4))
    check(len(covered) == 4*len(fields) and len(actual) == len(raw) and
          all(x == y for i, (x, y) in enumerate(zip(raw, actual)) if i not in covered), 'text')


def replay():
    blob = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    provenance(blob)
    elf = ELFFile(io.BytesIO(blob))

    def read(va, size):
        pos, = elf.address_offsets(va, size)
        return blob[pos:pos+size]

    relative = {r['r_offset']: r['r_addend'] for r in
                elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type'] == 8}
    cat = load(ROOT / 'research/catalogue/byte-coverage.json')
    wanted = {SHUFFLE, RANGE, PEER, WIDE, CALLER, 0x5bb9850, 0x5bba800, 0x1680cbf, 0x1680e60}
    windows = {w['start']: w for w in cat['windows'] if w['start'] in wanted}
    with (ROOT / 'work/index/node-115-fde.tsv').open() as f:
        rows = {int(r['start_va'], 16): r for r in csv.DictReader(f, delimiter='\t')
                if int(r['start_va'], 16) in wanted}

    def body(va):
        row = rows[va]
        size = int(row['size'])
        fde = int(row['fde_va'], 16)
        check(struct.unpack('<iI', read(fde+8, 8)) == (va-fde-8, size), 'FDE range')
        b = read(va, size)
        w = windows[va]
        check(w['end'] == va+size and digest(b) == w['target_body_sha256'], 'catalogue')
        return b

    dest, msg, locations = anchors(read, body, relative, cat['data_windows'], windows)
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as out:
        built = build(out)
    check((WIDE - built[RANGE][2].data_size) & ~15 == RANGE, 'range preceding peer')
    for va, (name, obj, sec) in built.items():
        raw, actual = sec.data(), body(va)
        diff = [i for i, (x, y) in enumerate(zip(raw, actual)) if x != y]
        print(hex(va), name, 'catalogue equal', windows[va]['raw_equal_bytes'],
              'fresh equal', len(raw)-len(diff), 'of', len(raw), 'diff', diff)
        print('object', raw.hex())
        ins = decode(actual, va)
        if va == SHUFFLE:
            for a in (0x57e9203, 0x57e9207, 0x57e92a4, 0x57e92a6, 0x57e92a9, 0x57e9313):
                print(hex(a), ins[a].mnemonic, ins[a].op_str)
        fields = []
        alternatives = []
        for r, sym, n in relocs(obj, sec):
            off, kind, add = (r[k] for k in ('r_offset', 'r_info_type', 'r_addend'))
            if n.startswith('anon.'):
                target = data_target(obj, sym, locations[va], msg, read, relative, blob)
                expect = 2
            elif n == built[RANGE][0]:
                target, expect = RANGE, 4
            else:
                tag, = [k for k in dest if k in n]
                target, expect = dest[tag], 2 if tag == 'FORK_COUNTER' else 9
            check(kind == expect and add == -4 and raw[off:off+4] == bytes(4), 'RELA')
            i, = [i for i in ins.values() if i.address+i.size == va+off+4]
            check((i.imm_offset if kind == 4 else i.disp_offset) == va+off-i.address, 'field')
            if target == msg:
                alt = blob.index(b'cannot sample empty range')
                ro = elf.get_section_by_name('.rodata')
                alt += ro['sh_addr'] - ro['sh_offset']
                alternatives.append((off, alt))
            if target == locations[SHUFFLE]:
                alternatives.append((off, locations[RANGE]+24))
            fields.append((off, target+add-(va+off)))
            print(f'+{off:x}', {2: 'PC32', 4: 'PLT32', 9: 'GOTPCREL'}[kind],
                  add, n, '=>', hex(target))
        check(len(fields) == (8 if va == SHUFFLE else 9), 'field count')
        compare(raw, actual, fields)
        unwind(obj, sec, va, rows[va], read)
        check(len(alternatives) == (2 if va == SHUFFLE else 1), 'alternative count')
        for off, alt in alternatives:
            trial = [(k, alt-4-va-k if k == off else v) for k, v in fields]
            try:
                compare(raw, actual, trial)
            except ValueError as exc:
                check(str(exc) == 'relocation', 'wrong failure')
                print('rejected alternative', hex(alt), 'at', hex(va+off))
            else:
                raise ValueError('ambiguous placement')
        for off, reason in [(0, 'text'), (fields[0][0], 'relocation')]:
            bad = bytearray(actual)
            bad[off] ^= 1
            try:
                compare(raw, bad, fields)
            except ValueError as exc:
                check(str(exc) == reason, 'unexpected rejection')
                print('rejected', reason, 'bit flip', hex(va+off))
            else:
                raise ValueError('accepted corruption')
    print('PASS 777 text bytes, 17 RELA fields, 2 x 76 FDE bytes')


if __name__ == '__main__':
    replay()
