"""Static RE-002 #3929 replay. Read the node only as ELF data."""
import hashlib
import io
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess
import tarfile
import tempfile
import tomllib

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
BASE = HERE.parent
VA = 0x5c44b40
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def check(ok, why):
    if not ok:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build(tmp):
    lock = (BASE / 'RE-002-node115-vendor-census/build1/Cargo.lock').read_bytes()
    check(sha(lock) == '5865e4d8b9bdb8995f425d6b4218bb9969ee2e6051ee2eb51da57091eae7d889', 'lock')
    packages = tomllib.loads(lock.decode())['package']
    for name in ('arrayvec', 'num-traits', 'rust_decimal'):
        pkg, = [p for p in packages if p['name'] == name]
        folder = name + '-' + pkg['version']
        data = Path('work', folder + '.crate').read_bytes()
        check(sha(data) == pkg['checksum'], folder)
        print(folder, sha(data))
        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            archive.extractall(tmp, filter='data')
        args = ['rustc', '+1.95.0', '--crate-type=rlib', '-O', '-C', 'overflow-checks=yes',
                '--cap-lints', 'allow', '--cfg', 'feature="std"', '--crate-name', name.replace('-', '_'),
                '--edition=2018' if name == 'arrayvec' else '--edition=2021', folder + '/src/lib.rs']
        if name == 'rust_decimal':
            # Only the crate-level doc include needs OUT_DIR. Use the packaged README.
            args += ['--extern', 'num_traits=libnum_traits.rlib', '--extern', 'arrayvec=libarrayvec.rlib',
                     '--emit=obj', '-o', 'decimal.o']
            (tmp / 'README-lib.md').write_bytes((tmp / folder / 'README.md').read_bytes())
        subprocess.run(['env', 'OUT_DIR=' + str(tmp), *args], cwd=tmp, check=True)
    single = ELFFile(io.BytesIO((tmp / 'decimal.o').read_bytes()))
    subprocess.run(['env', 'OUT_DIR=' + str(tmp), *args[:-3], '-Ccodegen-units=16',
                    '-Cembed-bitcode=no', '--emit=link', '-o', 'libd.rlib'], cwd=tmp, check=True)
    lib = tmp / 'libd.rlib'
    for member in subprocess.check_output(['ar', 't', lib], text=True).splitlines():
        if member.endswith('.rcgu.o'):
            obj = ELFFile(io.BytesIO(subprocess.check_output(['ar', 'p', lib, member])))
            if any('ToPrimitive$GT$6to_f64' in s.name and s.name.startswith('.text.') for s in obj.iter_sections()):
                return single, obj
    raise ValueError('missing decimal member')


def record(shard, va):
    path = Path('research/byte-windows/dep-' + shard + '-01.json')
    row, = [r for r in json.loads(path.read_bytes())['windows'] if r['start'] == va]
    src = row['source']
    with open(src['path'], 'rb') as f:
        f.seek(src['offset'])
        raw = f.read(row['end'] - va)
    check(sha(raw) == src['body_sha256'], 'fixture')
    return row, raw


def relocs(obj, idx):
    sec, = [s for s in obj.iter_sections() if s['sh_type'] == 'SHT_RELA' and s['sh_info'] == idx]
    table = obj.get_section(sec['sh_link'])
    for r in sec.iter_relocations():
        yield r['r_offset'], r['r_info_type'], table.get_symbol(r['r_info_sym']), r['r_addend']


def verify(tmp):
    lib = BASE / 'RE-002-node115-whole-dep-compiler-builtins-proof/verify.py'
    check(sha(lib.read_bytes()) == 'ce81faa9343b6116c7bc21f4978cc7db3d3feb20816f7fd35836961744ef8be8', 'peer verifier')
    prior = runpy.run_path(str(lib))
    data = Path('artifacts/node/115/hl-node').read_bytes()
    check(sha(data) == SHA == prior['SHA'], 'ELF')
    elf = ELFFile(io.BytesIO(data))
    v = prior['prior']('node115-vendor-inventory/inventory.json')
    p = prior['prior']('build-provenance/provenance-115.json')
    comment = elf.get_section_by_name('.comment').data()
    commit = prior['COMMIT']
    check(v['target']['sha256'] == p['sha256'] == SHA and v['lld'] == '22.1.2'
          and ('rustc version ' + v['rustc']).encode() in comment and b'LLD 22.1.2' in comment
          and commit.encode() in prior['run']('rustc', '+1.95.0', '-Vv')
          and any(x['key'] == 'rustc.commit_path' and x['value'] == commit for x in p['facts'])
          and any(x['directory'] == 'rust_decimal' and not x['version_in_path'] for x in v['vendored'])
          and not re.search('compiler[-_]builtins', str(v['vendored']), re.I)
          and not re.search('compiler[-_]builtins|rust_decimal', str(v['forks']), re.I), 'provenance')
    print('node115', SHA, 'rustc', commit, 'LLD', v['lld'])
    text, ro, got, desc, dyn = [elf.get_section_by_name(n) for n in
                                ('.text', '.rodata', '.got', '.data.rel.ro', '.rela.dyn')]
    code, base, rd, rb = text.data(), text['sh_addr'], ro.data(), ro['sh_addr']
    frames = prior['fdes'](elf)
    funcs = prior['source_replay'](tmp, code, base)
    check(all(frames[a] == b for a, b in funcs.items()), 'builtins FDEs')

    def body(a):
        return code[a-base:frames[a]-base]

    def peer(shard, a):
        row, raw = record(shard, a)
        check(raw == body(a) and sha(raw) == row['target_body_sha256'], 'linked peer')
        return row

    helpers = {}
    for row in prior['prior']('node115-compiler-builtins-arithmetic-link/comparison.json')['rows']:
        name = row['symbol']
        if name.endswith('5round5round'):
            name = 'round'
        if name in ('round', '__floattidf', '__floatuntidf', '__udivti3', '__powidf2'):
            addr = int(row['start'], 16)
            check(addr in funcs, name)
            helpers[name] = addr
    panic = peer('rust-core', 0x1681dc0)['label'].split()[-1]
    helpers[panic] = 0x1681dc0
    peer('native-libraries', 0x5f7e420)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    literals = {}
    for addr, op, value in [(0x5f7e420, 'mulsd', struct.pack('<d', 10.)),
                             (helpers['round'], 'movapd', struct.pack('<QQ', 2**63, 2**63))]:
        matches = set()
        for ins in md.disasm(body(addr), addr):
            if ins.mnemonic != op or ins.operands[-1].type != capstone.x86.X86_OP_MEM:
                continue
            mem = ins.operands[-1].mem
            a = ins.address + ins.size + mem.disp
            if mem.base == capstone.x86.X86_REG_RIP and a >= rb and rd[a-rb:a-rb+len(value)] == value:
                matches.add(a)
        literals[value], = matches
        print('peer', hex(addr), op, value.hex(), '->', hex(literals[value]))

    single, obj = build(tmp)
    sym, = [s for s in obj.get_section_by_name('.symtab').iter_symbols()
            if 'ToPrimitive$GT$6to_f64' in s.name and s['st_info']['type'] == 'STT_FUNC']
    idx = sym['st_shndx']
    raw = obj.get_section(idx).data()
    row, fixture = record('vendored-crates', VA)
    other, = [s for s in single.iter_sections() if s.name.startswith('.text.') and 'ToPrimitive$GT$6to_f64' in s.name]
    miss = [i for i, (a, b) in enumerate(zip(other.data(), fixture)) if a != b]
    check(len(other.data()) == 669 and len(miss) == 11, 'single-object comparison')
    print('single object differences vs fixture', miss, 'bytes[58:87]', other.data()[58:87].hex())
    check(sym['st_value'] == 0 and len(raw) == sym['st_size'] == 669 and raw == fixture
          and frames[VA] == row['end'] == VA + len(raw), 'caller source/FDE')
    print('FDE', hex(VA), hex(frames[VA]), row['id'], sha(raw))
    print('object', raw.hex())
    refs = list(relocs(obj, idx))
    check(len(refs) == 10, 'RELA count')
    relative = [(a, b) for a, t, b in struct.iter_unpack('<QQq', dyn.data()) if t == 8]
    slots = {}
    for name, dest in sorted(helpers.items()):
        slots[name], = [a for a, b in relative if b == dest and got['sh_addr'] <= a < got['sh_addr'] + got['sh_size']]
        print('RELATIVE', hex(slots[name]), name, hex(dest), len(body(dest)), sha(body(dest)))

    def location(index):
        buf = obj.get_section(index).data()
        (off, kind, path, add), = relocs(obj, index)
        check((off, kind) == (0, 1) and len(buf) == 24 and buf[:8] == bytes(8), 'location pointer')
        n, line, col = struct.unpack_from('<QII', buf, 8)
        pos = path['st_value'] + add
        filename = obj.get_section(path['st_shndx']).data()[pos:pos+n]
        sysroot = prior['run']('rustc', '+1.95.0', '--print', 'sysroot').strip() + b'/lib/rustlib/src/rust/'
        check(filename.startswith(sysroot), 'sysroot prefix')
        canon = b'/rustc/' + commit.encode() + b'/' + filename[len(sysroot):]
        check(canon.endswith(b'/library/core/src/num/mod.rs'), 'core location')
        tail = struct.pack('<QII', len(canon), line, col)
        db, dd = desc['sh_addr'], desc.data()
        result, = [a for a, b in relative if db <= a < db+len(dd)-23 and dd[a-db+8:a-db+24] == tail
                   and rb <= b and rd[b-rb:b-rb+len(canon)] == canon]
        print('R_X86_64_64', off, add, canon.decode(), line, col, 'RELATIVE descriptor', hex(result))
        return result

    fields = []
    for off, kind, s, add in refs:
        check(add == -4 and raw[off:off+4] == bytes(4), 'source operand')
        label = s.name
        if kind == 9:
            target = slots[label]
        else:
            check(kind == 2, 'PC32')
            j = s['st_shndx']
            sec = obj.get_section(j)
            if sec.name.startswith('.data.rel.ro'):
                check(s['st_value'] == 0, 'descriptor offset')
                target, label = location(j), sec.name
            else:
                check(sec['sh_entsize'] in (8, 16), 'merge constant')
                pos = s['st_value']
                target = literals[sec.data()[pos:pos+sec['sh_entsize']]]
        fields.append((off, kind, label, target, add))

    captured = body(VA)
    check(sha(captured) == row['target_body_sha256'], 'caller hash')
    ends = {VA+o+4 for o, *_ in fields}
    reachable = {end: (pc, op) for end, pc, op, _ in prior['reachable'](code, base, VA, frames[VA], ends)}
    check(set(reachable) == ends, 'unreachable field')
    for off, kind, label, target, add in fields:
        pc, op = reachable[VA+off+4]
        print(off, hex(pc), op, 'GOTPCREL' if kind == 9 else 'PC32', label, add, hex(target),
              struct.pack('<i', target+add-VA-off).hex())

    def compare(entries):
        cursor = 0
        for off, _, _, target, add in entries:
            check(cursor <= off and raw[cursor:off] == captured[cursor:off], 'non-field')
            check(struct.unpack_from('<i', captured, off)[0] == target+add-VA-off, 'field ' + str(off))
            cursor = off+4
        check(raw[cursor:] == captured[cursor:], 'tail')

    compare(fields)
    # The prior incoming census stops at the GOT load. Follow its straight-line uses.
    start, = [pc for pc, op in reachable.values() if op == 'mov']
    calls = []
    for ins in md.disasm(captured[start-VA:], start):
        check(not ins.group(capstone.CS_GRP_JUMP) and not ins.group(capstone.CS_GRP_RET), 'split path')
        if ins.address == start:
            check(ins.op_str.startswith('r13, ') and ins.address + ins.size + ins.disp == slots['__floattidf'],
                  'signed helper load')
        else:
            check(not {'r13', 'r13d', 'r13w', 'r13b'}.intersection(ins.reg_name(r) for r in ins.regs_access()[1]),
                  'r13 overwritten')
        if ins.mnemonic == 'call':
            if ins.op_str == 'r13':
                name = '__floattidf'
            else:
                check(ins.address + ins.size + ins.disp == slots['__floatuntidf'], 'unsigned call')
                name = '__floatuntidf'
            calls.append(name)
            print(hex(ins.address), ins.bytes.hex(), name)
            if len(calls) == 3:
                break
    check(calls == ['__floattidf', '__floatuntidf', '__floattidf'], 'conversion order')
    print('raw differences', [i for i, (a, b) in enumerate(zip(raw, captured)) if a != b])
    print('raw equal', sum(a == b for a, b in zip(raw, captured)), 'placed 669/669 masked 0')
    # Corrupt the actual object RELA symbol index, leaving bytes and target untouched.
    sec, = [s for s in obj.iter_sections() if s['sh_type'] == 'SHT_RELA' and s['sh_info'] == idx]
    bad = bytearray(obj.stream.getvalue())
    pos = sec['sh_offset']
    src, = [i for i, r in enumerate(refs) if r[2].name == '__floatuntidf']
    check(refs[0][2].name == '__floattidf' and sec['sh_entsize'] == 24, 'control setup')
    bad[pos+12:pos+16] = bad[pos+24*src+12:pos+24*src+16]
    off, kind, s, add = next(relocs(ELFFile(io.BytesIO(bad)), idx))
    check(s.name == '__floatuntidf', 'corrupt ELF')
    try:
        compare([(off, kind, s.name, slots[s.name], add), *fields[1:]])
    except ValueError as exc:
        check(str(exc) == 'field 89', 'unexpected rejection')
        print('REJECT signed RELA redirected to unsigned at', exc)
    else:
        raise ValueError('corruption accepted')


if __name__ == '__main__':
    with tempfile.TemporaryDirectory(dir=Path('work').resolve()) as folder:
        verify(Path(folder))
