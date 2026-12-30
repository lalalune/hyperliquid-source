"""Static RE-012 #3911. Compare compiler-emitted decoder source records."""
from io import BytesIO
from pathlib import Path
from struct import iter_unpack, pack, unpack_from
import runpy

here = Path(__file__).resolve().parent
rpc = runpy.run_path(str(here.parent/'rpc-placement/place.py'))
prefix = '/home/ubuntu/hl/code_Mainnet/z_vendor/lz4_flex'
flags = ['--remap-path-prefix=lz4_flex-0.11.6='+prefix]
section, digest = rpc['section'], rpc['digest']
wanted = {}
for field in rpc['rec']['bindings']:
    role = field['role']
    if role.startswith('/'):
        va, _ = rpc['resolve'](role, field['kind'])
        assert wanted.setdefault(role, va) == va
print('wanted',len(wanted))


def collect(raw):
    obj = rpc['base']['ELFFile'](BytesIO(raw))
    symbol = obj.get_section_by_name('.symtab').get_symbol
    out = {}
    for s in obj.iter_sections():
        if s['sh_size'] != 24 or not s.name.startswith('.data.rel.ro'):
            continue
        reloc = obj.get_section_by_name('.rela'+s.name)
        if not reloc or reloc.num_relocations() != 1:
            continue
        r = reloc.get_relocation(0)
        sym = symbol(r['r_info_sym'])
        if not isinstance(sym['st_shndx'], int):
            continue
        offset = sym['st_value'] + r['r_addend']
        length, line, col = unpack_from('<QII', s.data(), 8)
        if not 0 < length < 256:
            continue
        name = obj.get_section(sym['st_shndx']).data()[offset:offset+length]
        for role in wanted:
            suffix, l, c = role.split(':')
            if name.endswith(suffix.encode()) and (line,col) == (int(l),int(c)):
                assert (r['r_offset'], r['r_info_type']) == (0,1)
                pair = s.data(), name
                assert out.setdefault(role, pair) == pair
    return out


def compile_records(extra):
    import tarfile
    from tempfile import TemporaryDirectory
    from subprocess import check_output
    with TemporaryDirectory(dir='work') as tmp:
        base = rpc['base']
        with tarfile.open(base['ARCHIVE']) as archive:
            archive.extractall(tmp, filter='data')
        flags = ['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3',
                 '-Coverflow-checks=yes', '-Cembed-bitcode=yes', *extra]
        check_output(flags + ['-Ccodegen-units=1', '--crate-type=rlib',
                     '--crate-name=lz4_flex', 'lz4_flex-0.11.6/src/lib.rs'] +
                     ['--cfg=feature="'+f+'"' for f in
                      ('std','safe-encode','safe-decode','checked-decode')], cwd=tmp)
        probe = base['PROBE'].read_text(encoding="utf-8").replace('pub fn', '#[no_mangle]\npub fn')
        Path(tmp, 'probe.rs').write_text(probe, encoding="utf-8")
        check_output(flags + ['-Ccodegen-units=16', '--crate-type=cdylib',
                     '--extern=lz4_flex=liblz4_flex.rlib', '-Clto=thin',
                     '-Csave-temps', 'probe.rs'], cwd=tmp)
        result = {}
        for file in sorted(Path(tmp).glob('probe.probe*.o')):
            raw = file.read_bytes()
            rows = collect(raw)
            if rows:
                print(file.name, digest(raw), len(rows))
            for key, row in rows.items():
                assert result.setdefault(key,row) == row
        return result


mapped = compile_records(flags)
print('missing', sorted(wanted.keys()-mapped.keys()))
assert mapped.keys() == wanted.keys() and mapped == compile_records(flags)
old = compile_records([])
assert old.keys() == mapped.keys()
data = section('.data.rel.ro')
storage = data.data()
rela = section('.rela.dyn')
records = {}
for i, (a, kind, value) in enumerate(iter_unpack('<QQq', rela.data())):
    if a in wanted.values():
        assert a not in records
        records[a] = (rela['sh_addr']+24*i, pack('<QQq', a, kind, value))
assert len(records) == len(wanted) == 16
before = after = changed = 0
for role, a in sorted(wanted.items(), key=lambda item: item[1]):
    body, path = mapped[role]
    prior, original = old[role]
    assert body[:8] == bytes(8) and rpc['const'].count(path) == 1
    addr = rpc['ro'] + rpc['const'].index(path)
    off = a-data['sh_addr']
    assert 0 <= off <= len(storage)-24
    actual = storage[off:off+24]
    va, dynamic = records[a]
    expected = pack('<QQq', a, 8, addr)
    assert body == actual and expected == dynamic
    if role.startswith('/src/'):
        assert path != original and prior != actual and original not in rpc['const']
    else:
        assert (prior, original) == (body, path)
    print(role, hex(a), prior.hex(), body.hex(), hex(va), expected.hex(), digest(path))
    if a == 0x6496f28:
        continue  # compressor-locations already covers this sink record
    before += sum(x == y for x,y in zip(prior,actual))
    after += len(body)+len(expected)
    for i in range(48):
        bad = bytearray(body+expected)
        bad[i] ^= 1
        assert bad != actual+dynamic
        changed += 1
assert after == changed == 720
print('excluding shared 6496f28: location bytes', before, '-> 360; RELA 360; mutations rejected', changed)
