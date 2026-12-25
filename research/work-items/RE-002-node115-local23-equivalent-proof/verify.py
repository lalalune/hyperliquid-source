"""RE-002 #3929. Static target, locked independent Rust builds. Run at repo root."""
import csv
import json
import re
import struct
import subprocess
import tempfile
import tomllib
from hashlib import sha256
from io import BytesIO
from pathlib import Path

import capstone as cs
from capstone.x86 import X86_REG_RIP
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")

RES, REL, FIND = 0x3bf4b00, 0x3c0daf0, 0x3ee69c0
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def digest(b):
    return sha256(b).hexdigest()


blob = Path('artifacts/node/115/hl-node').read_bytes()
assert digest(blob) == SHA
elf = ELFFile(BytesIO(blob))
assert elf['e_machine'] == 'EM_X86_64'
print('node115', SHA, 'capstone', cs.__version__)
sections = list(elf.iter_sections())


def read(p, size):
    s, = [s for s in sections if s['sh_flags'] & 2 and s['sh_type'] != 'SHT_NOBITS'
          and 0 <= p-s['sh_addr'] <= s['sh_size']-size]
    off = p-s['sh_addr']+s['sh_offset']
    return blob[off:off+size]


relative = {p: a for p, info, a in struct.iter_unpack(
    '<QQq', elf.get_section_by_name('.rela.dyn').data()) if info == 8}
locations = {}
for p, a in relative.items():
    if 0x430400 <= a < 0xb9ea40 and blob.startswith((b'/home/', b'l1/'), a):
        n, line, col = struct.unpack('<QII', read(p+8, 16))
        if 0 < n < 180:
            path = read(a, n).split(b'z_vendor/')[-1]
            locations[p] = (path, line, col)

with open('work/index/node-115-fde.tsv') as f:
    index = {int(r['start_va'], 16): (int(r['fde_va'], 16), int(r['size']))
             for r in csv.DictReader(f, delimiter='\t')}
wanted = {RES, REL, FIND, 0x4717440, 0x3ccabb0, 0x3f16820, 0x3d08df0, 0x1680cbf}
catalog = {r['start']: r for r in json.loads(Path(
    'research/catalogue/byte-coverage.json').read_bytes())['windows'] if r['start'] in wanted}
assert catalog.keys() == wanted
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def body(start):
    fde, size = index[start]
    delta, extent = struct.unpack('<iI', read(fde+8, 8))
    assert fde+8+delta == start and extent == size
    raw = read(start, size)
    if start in catalog:
        r = catalog[start]
        assert digest(raw) == r['target_body_sha256'] and start+size == r['end']
        print(r['id'], r['raw_equal_bytes'], '/', size, digest(raw))
    return raw


def decode(start):
    raw = body(start)
    code = {i.address: i for i in md.disasm(raw, start)}
    assert sum(i.size for i in code.values()) == len(raw)
    for i in code.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            dest = i.operands[0].imm
            assert dest in code or dest in index
    print('FDE', hex(start), hex(index[start][0]), len(raw), 'instructions', len(code))
    return code


def destination(i):
    op = i.operands[-1]
    if op.type == cs.CS_OP_IMM:
        return op.imm
    assert op.type == cs.CS_OP_MEM and op.mem.base == X86_REG_RIP
    return i.address+i.size+op.mem.disp


def witness(start, sites):
    code = decode(start)
    results = []
    for addr, mnemonic in sites:
        i = code[addr]
        assert i.mnemonic == mnemonic
        results.append(destination(i))
        print('peer', hex(addr), mnemonic, hex(results[-1]))
    return results


# Establish all predictions before inspecting the measured reservation instructions.
left, = witness(0x3bf2be0, [(0x3bf3418, 'lea')])
right, = witness(0x3bf61d0, [(0x3bf64ce, 'lea')])
assert locations[left] == (b'l1/src/spot_clearinghouse/impl_outcome.rs', 555, 42)
assert locations[right] == (b'l1/src/spot_meta.rs', 590, 25)
assert right-left == 48
loc = left+24
peers = witness(0x3bfa910, [(p, 'call') for p in
                           (0x3bfa944, 0x3bfa987, 0x3bfa9e7, 0x3bfa9ef)])
drop, = witness(0x3bf5120, [(0x3bf548e, 'call')])
assert peers == [0x4717440, FIND, 0x3ccabb0, 0x3f16820] and drop == 0x3d08df0
got, = [p for p, a in relative.items() if a == 0x1680cbf and p >= elf.get_section_by_name('.got')['sh_addr']
        and p < elf.get_section_by_name('.got')['sh_addr']+elf.get_section_by_name('.got')['sh_size']]
for p in sorted(wanted-{RES, REL, FIND}):
    body(p)
predicted = peers + [drop, loc, got]
lookup = decode(FIND)
assert destination(lookup[0x3ee6a3e]) == 0x3ee6acf
assert destination(lookup[0x3ee6a7c]) == 0x3ee6a10
assert destination(lookup[0x3ee6a7e]) == 0x3ee6aac
assert destination(lookup[0x3ee6ad9]) == got
for p, i in lookup.items():
    if 0x3ee6a4b <= p <= 0x3ee6a7e:
        print(hex(p), i.mnemonic, i.op_str)


def relas(obj, section):
    sec = obj.get_section_by_name('.rela'+section.name)
    syms = obj.get_section(sec['sh_link'])
    for r in sec.iter_relocations():
        sym = syms.get_symbol(r['r_info_sym'])
        idx = sym['st_shndx']
        sub = obj.get_section(idx) if isinstance(idx, int) else None
        yield (r['r_offset'], r['r_info_type'], r['r_addend'], sym.name or sub.name, sub)


def source_location(obj, sec):
    (offset, kind, add, _, string), = relas(obj, sec)
    assert (offset, kind) == (0, 1)
    n, line, col = struct.unpack_from('<QII', sec.data(), 8)
    path = string.data()[add:add+n].split(b'vendor/')[-1]
    return re.sub(rb'^indexmap-[0-9.]+/', b'indexmap/', path), line, col


def check_location(obj, sec, expected):
    if source_location(obj, sec) != expected:
        raise ValueError("entry source location mismatch")


def comparison(obj, addr, token, expected):
    sec, = [s for s in obj.iter_sections() if s.name.startswith('.text.') and token in s.name]
    raw = sec.data()
    code = lookup if addr == FIND else decode(addr)
    target = body(addr)
    assert len(raw) == len(target) and digest(raw) == expected
    rows = list(relas(obj, sec))
    diff = [j for j, (a, b) in enumerate(zip(raw, target)) if a != b]
    print('equal', len(raw)-len(diff))
    assert len(raw)-len(diff) == {RES: 270, REL: 286, FIND: 268}[addr]
    assert set(diff) <= {o+j for o, *_ in rows for j in range(4)}
    print(hex(addr), 'object', digest(raw), raw.hex())
    print('raw differences', diff)
    sources = []
    for k, (o, kind, add, name, sub) in enumerate(rows):
        inst, = [i for i in code.values() if i.address+i.size == addr+o+4]
        dest = destination(inst)
        assert add == -4 and raw[o:o+4] == bytes(4)
        label = re.sub(r'17h[0-9a-f]{16}E$', '', name)
        label = re.sub(r'C[s][a-zA-Z0-9]+_', '', label)
        if kind == 2:
            label = 'data'
        print('RELA', hex(o), kind, add, label, 'observed', hex(dest), hex(relative.get(dest, 0)))
        if kind == 2 and addr != REL:
            src = source_location(obj, sub)
            print('source', src, 'target', locations[dest])
            sources.append((src, locations[dest]))
        if kind == 9 and addr == FIND:
            assert relative[dest] == (0x1680cbf if 'bounds' in name else 0x1681da0)
        if addr != FIND and ('4find17h' in name or '4hash17h' in name):
            assert dest == peers[int('4find17h' in name)]
            print('helper lengths', sub['sh_size'], index[dest][1])
        if addr == RES:
            symbol = ['4hash17h', '4find17h', '5entry17h', '10or_default17h',
                      '7discard17h', '.data.rel.ro.', 'panic_bounds_check'][k]
            assert symbol in name and kind == [4, 4, 4, 4, 4, 2, 9][k]
            field = struct.pack('<i', predicted[k]+add-(addr+o))
            assert field == target[o:o+4]
            print('predicted', hex(predicted[k]), field.hex())
            if kind == 2:
                check_location(obj, sub, locations[loc])
                corrupt = bytearray(obj.stream.getvalue())
                # Flip the low column bit in the actual compiled Location record.
                corrupt[sub['sh_offset']+20] ^= 1
                bad = ELFFile(BytesIO(corrupt))
                try:
                    check_location(bad, bad.get_section_by_name(sub.name), locations[loc])
                except ValueError as err:
                    assert str(err) == "entry source location mismatch"
                    print('rejected corrupt ET_REL column 26 -> 27')
                else:
                    raise AssertionError('corrupt Location accepted')
                alt, = [p for p, v in locations.items() if v == src and p != loc]
                assert struct.pack('<i', alt+add-(addr+o)) != field
                print('rejected duplicate', hex(alt))
    assert len(rows) == {RES: 7, REL: 9, FIND: 8}[addr]
    return sources


def build(mode, tmp):
    root = Path('src/node115-risk-spot-hold-'+mode)
    reserve = mode == 'reserve'
    cargo = ['cargo', '+1.95.0']
    common = ['--locked', '--offline', '--manifest-path', root/'Cargo.toml']
    meta = json.loads(subprocess.check_output(cargo+['metadata', '--format-version=1', *common]))
    print(mode, 'lock', digest((root/'Cargo.lock').read_bytes()))
    versions = dict(zip(('indexmap', 'hashbrown', 'equivalent'),
                        ('2.7.1', '0.15.2', '1.0.3') if reserve else ('2.10.0', '0.15.4', '1.0.2')))
    features = {n['id']: n['features'] for n in meta['resolve']['nodes']}
    for package in meta['packages']:
        name = package['name']
        if name in ('equivalent', 'indexmap', 'hashbrown'):
            assert versions.pop(name) == package['version']
            path = root/'vendor'/(name+'-'+package['version'])
            assert Path(package['manifest_path']) == (path/'Cargo.toml').resolve()
            active = sorted(features[package['id']])
            assert active == (['default', 'std'] if name == 'indexmap' else [])
            print(path, active, digest((path/'Cargo.toml').read_bytes()), digest((path/'src/lib.rs').read_bytes()))
    assert not versions
    flags = [*common, '--target-dir', tmp, '--release', '-j2', '-q']
    deps = tmp/'release/deps'
    if reserve:
        subprocess.run(cargo+['build', *flags], check=True)
        lib, = deps.glob('libindexmap-*.rlib')
        obj = tmp/'connected.o'
        subprocess.run(['rustc', '+1.95.0', '--edition=2024', '-Copt-level=3',
                        '-Coverflow-checks=yes', '-Ccodegen-units=1', '-Crelocation-model=pie',
                        '--extern', f'indexmap={lib}', '-L', f'dependency={deps}',
                        root/'connected.rs', '--emit=obj', '-o', obj], check=True)
    else:
        subprocess.run(cargo+['rustc', *flags, '--bin', 'spot_release', '--',
                              '--emit=obj', '-Crelocation-model=pie'], check=True)
        obj, = deps.glob('spot_release-*.o')
    return ELFFile(BytesIO(obj.read_bytes()))


assets = Path('src/node115-assets')
assert all(p['name'] != 'equivalent' for p in tomllib.loads((assets/'Cargo.lock').read_text())['package'])
eq = [next(root.glob('vendor/equivalent-*/src/lib.rs')) for root in
      [assets, Path('src/node115-risk-spot-hold-reserve'), Path('src/node115-risk-spot-hold-release')]]
assert eq[0].read_bytes() == eq[1].read_bytes()
print('assets lock absent equivalent', digest(eq[0].read_bytes()))
lines = [[l for l in f.read_bytes().splitlines() if not l.startswith(b'///')] for f in eq]
assert lines[1] == lines[2] and b'        PartialEq::eq(self, key.borrow())' in lines[1]
print('identical after excluding /// lines', digest(b'\n'.join(lines[1])))
assert b'equivalent-' not in blob
print(subprocess.check_output(['rustc', '+1.95.0', '--version'], text=True).strip())
for mode in ('reserve', 'release'):
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        obj = build(mode, Path(tmp))
        if mode == 'reserve':
            comparison(obj, RES, '17spot_try_add_hold17h', '29c211e08161b8faf68312c74e759a5655cc64064fc63b5a0a4edfc76e4e192d')
        else:
            comparison(obj, REL, '17spot_hold_release17h', 'cbd4129b5fc74563c358fd564554db6985165779912fbc7be09ef90de9d82bf7')
        srcs = comparison(obj, FIND, '4find17h', 'ad6e44e1e8c702a99634e94df76fa7fd7d906a0c9af82deb21b9ea18a6c772ea')
        assert [s == t for s, t in srcs] == ([True]*4 if mode == 'reserve' else [False, False, True, False])
