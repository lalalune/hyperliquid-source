"""Static #115 test of the locked Tokio/Mio graph. Run from checkout root."""
import csv
import io
import json
import struct
import subprocess
import tempfile
import tomllib
from hashlib import sha256
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

assert __debug__
ROOT = Path('src/hl-node')
PACKETS = Path(__file__).resolve().parent.parent
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
ROOTS = {'tcp6accept': 0x475b050, 'uds4pair': 0x475b160,
         'TcpStream7connect': 0x475b2e0, 'TcpListener4bind': 0x475b3f0}
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def run(*command):
    return subprocess.check_output(command)


def cargo(cmd, *args):
    return run('cargo', '+1.95.0', cmd, '--locked', '--offline',
               '--manifest-path', ROOT / 'Cargo.toml', *args)


def closure():
    meta = json.loads(cargo('metadata', '--format-version=1'))
    nodes = {n['id']: n for n in meta['resolve']['nodes']}
    packages = {p['id']: p for p in meta['packages']}
    tokio, = [i for i in nodes if packages[i]['name'] == 'tokio']
    assert packages[tokio]['version'] == '1.53.1' and 'net' in nodes[tokio]['features']
    manifest = tomllib.loads(Path(packages[tokio]['manifest_path']).read_text())
    features = manifest['features']['net']
    assert {'mio/net', 'mio/os-poll', 'mio/os-ext', 'socket2'} <= set(features)
    table = json.loads((PACKETS/'RE-002-i11387-crate-version-table/table.json').read_text())
    assert table['target_sha256'] == SHA
    print('tokio 1.53.1 net', features)
    for name, version, flags in [('mio', '1.2.5', ['net', 'os-ext', 'os-poll']),
                                 ('socket2', '0.6.5', ['all'])]:
        dep, = [d for d in packages[tokio]['dependencies']
                if d['name'] == name and d['kind'] is None and 'tokio_unstable' not in (d['target'] or '')]
        child, = [i for i in nodes[tokio]['dependencies'] if packages[i]['name'] == name]
        assert packages[child]['version'] == version and sorted(nodes[child]['features']) == flags
        assert dep['req'] == {'mio': '^1.2.0', 'socket2': '^0.6.3'}[name]
        floor = tuple(map(int, dep['req'][1:].split('.')))
        # Only stable triples in these two rows. Cargo caret preserves first nonzero.
        prefix = 1 if floor[0] else 2
        row, = [r for r in table['rows'] if r['directory'] == name]
        fit = []
        for v in row['versions']:
            t = tuple(map(int, v.split('.')))
            if t >= floor and t[:prefix] == floor[:prefix]:
                fit.append(v)
        assert version in fit
        print(name, dep['req'], 'locked', version, flags, 'table', row['versions'], 'edge fits', fit)


def objects(archive):
    for member in run('ar', 't', archive).decode().splitlines():
        if not member.endswith('.o'):
            continue
        obj = ELFFile(io.BytesIO(run('ar', 'p', archive, member)))
        for sym in obj.get_section_by_name('.symtab').iter_symbols():
            if not sym['st_size'] or sym['st_info']['type'] != 'STT_FUNC':
                continue
            for key in ROOTS:
                if key+'17h' in sym.name:
                    yield key, obj, sym


def data(obj, sym):
    pos = sym['st_value']
    return obj.get_section(sym['st_shndx']).data()[pos:pos+sym['st_size']]


def location(obj, sym):
    sec = obj.get_section(sym['st_shndx'])
    rel, = obj.get_section_by_name('.rela'+sec.name).iter_relocations()
    assert (rel['r_offset'], rel['r_info_type'], rel['r_addend']) == (0, 1, 0)
    path = data(obj, obj.get_section_by_name('.symtab').get_symbol(rel['r_info_sym']))
    ptr, n, line, col = struct.unpack('<QQII', data(obj, sym))
    assert ptr == 0 and len(path.rstrip(b'\0')) == n
    return path[:n].split(b'/library/')[-1], line, col


def read(va, count):
    off, = elf.address_offsets(va, count)
    return binary[off:off+count]


def frame(va):
    end, fde = frames[va]
    # PC-relative sdata4 encoding in the two observed CIE families.
    start, size = struct.unpack('<iI', read(fde+8, 8))
    assert fde+8+start == va and size == end-va
    body = read(va, size)
    ins = list(md.disasm(body, va))
    assert sum(i.size for i in ins) == size
    return body, ins


def relocs():
    syms = elf.get_section_by_name('.dynsym')
    out = {}
    for name in ['.rela.dyn', '.rela.plt']:
        for addr, info, add in struct.iter_unpack('<QQq', elf.get_section_by_name(name).data()):
            kind = info & 0xffffffff
            if kind in (6, 7, 8):
                out[addr] = (kind, add if kind == 8 else syms.get_symbol(info >> 32).name)
    return out


def check(key, obj, sym, target, ins, verbose=True):
    va = ROOTS[key]
    raw = data(obj, sym)
    assert len(target) == len(raw)
    sec = obj.get_section(sym['st_shndx'])
    assert sym['st_value'] == 0 and sec.data() == raw
    fixed = set(range(len(raw)))
    fields = []
    locs = []
    for rel in obj.get_section_by_name('.rela'+sec.name).iter_relocations():
        off, kind = rel['r_offset'], rel['r_info_type']
        assert rel['r_addend'] == -4 and kind in (2, 4, 9)
        ref = obj.get_section_by_name('.symtab').get_symbol(rel['r_info_sym'])
        name = ref.name
        i, = [i for i in ins if i.address+i.size == va+off+4]
        assert i.address + (i.imm_offset if kind == 4 else i.disp_offset) == va+off
        dest = va+off+4+struct.unpack_from('<i', target, off)[0]
        if kind == 9:
            if name.endswith('expect_failed'):
                assert dynamic[dest] == (8, 0x1680bd0)
                name = 'expect_failed'
            else:
                assert dynamic[dest] == (6, name)
        elif kind == 4:
            if name == '_Unwind_Resume':
                stub = read(dest, 6)
                assert stub[:2] == b'\xff\x25'
                assert dynamic[dest+6+struct.unpack_from('<i', stub, 2)[0]] == (7, name)
            else:
                assert 'drop_in_place$LT$std..io..error..Error$GT$' in name and dest == 0x475b210
                name = 'drop_io_error'
        elif ref['st_size'] == 8:
            assert data(obj, ref) == read(dest, 8) == b'fd != -1'
            name = 'message'
        else:
            locs.append(location(obj, ref))
            assert dynamic[dest][0] == 8
            n, line, col = struct.unpack('<QII', read(dest+8, 16))
            path = read(dynamic[dest][1], n)
            assert (path.split(b'/library/')[-1], line, col) == (b'std/src/os/unix/net/stream.rs', 707, 61)
            name = 'Location'
        fields.append(f'{off:x}/{kind}:{name}@{dest:x}')
        assert raw[off:off+4] == bytes(4)
        for pos in range(off, off+4):
            fixed.remove(pos)
    assert all(raw[pos] == target[pos] for pos in fixed)
    if verbose:
        print(key, hex(va), len(raw), 'raw_equal', sum(a == b for a,b in zip(raw,target)),
              'fixed', len(raw)-4*len(fields), 'object_sha256', sha256(raw).hexdigest())
        print(*fields)
    if locs:
        assert len(locs) == 2 and locs[0] == locs[1]
        return locs[0]


def compare(archive, tokio):
    imports = run("nm", "--undefined-only", tokio).decode().split()
    definitions = {}
    for member in run("ar", "t", archive).decode().splitlines():
        if member.endswith(".o"):
            obj = ELFFile(io.BytesIO(run("ar", "p", archive, member)))
            for sym in obj.get_section_by_name(".symtab").iter_symbols():
                if sym["st_size"] and "drop_in_place$LT$std..io..error..Error$GT$" in sym.name:
                    definitions[sym.name] = sym["st_size"]
    seen = []
    locs = []
    for key, obj, sym in objects(archive):
        if key == "TcpListener4bind":
            assert sym.name in imports
            print("Tokio undefined symbol resolved in Mio", sym.name.split("17h")[0])
            assert dynamic[0x64e70a8] == (8, ROOTS[key])
            for site in (0x2a6481a, 0x2b90c7c, 0x5a5ef5b):
                start, = [a for a,(end,_) in frames.items() if a <= site < end]
                call, = [i for i in frame(start)[1] if i.address == site]
                assert call.bytes[:2] == b"\xff\x15" and site+6+call.disp == 0x64e70a8
                print("bind xref", hex(start), hex(site), call.bytes.hex())
        if key == "TcpStream7connect":
            sec = obj.get_section(sym["st_shndx"])
            names = [obj.get_section_by_name(".symtab").get_symbol(r["r_info_sym"]).name
                     for r in obj.get_section_by_name(".rela"+sec.name).iter_relocations()]
            helper, = [n for n in names if n in definitions]
            sizes = definitions[helper], len(frame(0x475b210)[0])
            print("drop_io_error source vs target size", sizes)
            assert sizes == (172, 206)
        target, ins = frame(ROOTS[key])
        loc = check(key, obj, sym, target, ins)
        seen.append(key)
        if loc:
            locs.append(loc)
        if key == 'TcpListener4bind':
            for off in [0, 0xee]:
                damaged = bytearray(target)
                damaged[off] ^= 1
                try:
                    check(key, obj, sym, damaged, ins, False)
                except (AssertionError, KeyError):
                    print('rejected bind corruption', hex(off))
                else:
                    raise AssertionError('missed corruption')
    # LLVM may reverse the two identical uds::pair bodies in an archive.
    for loc in sorted(locs):
        print('source Location', loc)
    assert sorted(seen) == sorted([*ROOTS, 'uds4pair'])
    assert sorted(locs) == [(b'std/src/os/unix/net/datagram.rs', 976, 63),
                            (b'std/src/os/unix/net/stream.rs', 707, 61)]


binary = Path('artifacts/node/115/hl-node').read_bytes()
assert sha256(binary).hexdigest() == SHA
elf = ELFFile(io.BytesIO(binary))
dynamic = relocs()
with open('work/index/node-115-fde.tsv') as f:
    frames = {int(r['start_va'],16): (int(r['end_va'],16), int(r['fde_va'],16))
              for r in csv.DictReader(f, delimiter='\t')}
print(SHA)
closure()
with tempfile.TemporaryDirectory(dir='work') as tmp:
    args = ['--release', '--lib', '-j2', '--target-dir', tmp]
    cargo('build', '-p', 'tokio', *args)
    deps = Path(tmp)/'release/deps'
    archive, = sorted(deps.glob('libmio-*.rlib'))
    tokio, = sorted(deps.glob("libtokio-*.rlib"))
    compare(archive, tokio)
    cargo('rustc', '-p', 'mio', *args, '--', '-Ccodegen-units=1')
    control, = set(deps.glob('libmio-*.rlib')) - {archive}
    sizes = {k:s['st_size'] for k,o,s in objects(control)}
    print('one CGU', sorted(sizes.items()))
    assert sizes['TcpListener4bind'] != len(frame(ROOTS['TcpListener4bind'])[0])
