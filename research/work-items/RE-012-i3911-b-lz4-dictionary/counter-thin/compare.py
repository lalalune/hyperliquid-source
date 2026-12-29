"""RE-012 #3911. Compare five LZ4 functions from one ThinLTO object."""
from io import BytesIO
from pathlib import Path
from struct import pack
from subprocess import check_output
from tempfile import TemporaryDirectory
import runpy
import tarfile

from elftools.elf.elffile import ELFFile

here = Path(__file__).resolve().parent
# Replay the four original placements, including caller, FDE and digest checks.
base = runpy.run_path(str(here.parent / 'compressor-placement/replay.py'))
counter = 0x477e7c0
sizes = {**base['sizes'], 385: counter}


def build(units=1, extra=()):
    with TemporaryDirectory(dir='work') as tmp:
        with tarfile.open(base['ARCHIVE']) as src:
            src.extractall(tmp, filter='data')
        flags = ['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3',
                 '-Coverflow-checks=yes', '-Cembed-bitcode=yes', *extra]
        check_output(flags + [f'-Ccodegen-units={units}', '--crate-type=rlib',
                     '--crate-name=lz4_flex', 'lz4_flex-0.11.6/src/lib.rs'] +
                     ['--cfg=feature="'+f+'"' for f in
                      ('std','safe-encode','safe-decode','checked-decode')], cwd=tmp)
        probe = base['PROBE'].read_text(encoding="utf-8").replace('pub fn', '#[no_mangle]\npub fn')
        Path(tmp, 'probe.rs').write_text(probe, encoding="utf-8")
        check_output(flags + ['-Ccodegen-units=16', '--crate-type=cdylib',
                     '--extern=lz4_flex=liblz4_flex.rlib', '-Clto=thin',
                     '-Csave-temps', 'probe.rs'], cwd=tmp)
        matches = []
        for path in Path(tmp).glob('probe.probe*.o'):
            obj = ELFFile(BytesIO(path.read_bytes()))
            if any(s.name.startswith('.text.') and '16count_same_bytes17h' in s.name
                   for s in obj.iter_sections()):
                matches.append(path.read_bytes())
        raw, = matches
        return raw


def compare():
    for units, expected in [(16, 312), (1, 385)]:
        raw = build(units)
        obj = ELFFile(BytesIO(raw))
        count, = [s for s in obj.iter_sections() if s.name.startswith('.text.')
                  and '16count_same_bytes17h' in s.name]
        print('ThinLTO dependency CGUs', units, count.name, count['sh_size'])
        assert count['sh_size'] == expected
    assert raw == build()
    print('two identical objects', base['digest'](raw))
    seen = set()
    edges = set()
    fields = 0
    for s in obj.iter_sections():
        if not s.name.startswith('.text.') or s['sh_size'] not in sizes:
            continue
        pc = sizes[s['sh_size']]
        assert pc not in seen
        seen.add(pc)
        body = bytearray(s.data())
        target = base['code'](pc, len(body))
        rels = obj.get_section_by_name('.rela'+s.name)
        used = set()
        print(hex(pc), s.name, len(body), 'unplaced', base['digest'](body))
        if pc == counter:
            print('raw', body.hex())
        for r in rels.iter_relocations():
            off = r['r_offset']
            role, dest, alternatives = base['resolve'](obj, r)
            assert not used.intersection(range(off, off+4))
            assert body[off:off+4] == bytes(4)
            used.update(range(off, off+4))
            disp = pack('<i', dest-4-pc-off)
            body[off:off+4] = disp
            fields += 1
            if pc == counter or dest == counter:
                print(hex(pc+off), r['r_info_type'], role, hex(dest), disp.hex())
            if dest == counter:
                assert body[off-1] == 0xe8 and r['r_info_type'] == 4
                edges.add(pc)
            for bad in [dest+1, *alternatives]:
                assert pack('<i', bad-4-pc-off) != target[off:off+4]
        assert body == target, (hex(pc), [i for i,(x,y) in enumerate(zip(body,target)) if x!=y][:20])
        if pc == counter:
            print('placed', body.hex())
        for i in range(len(body)):
            body[i] ^= 1
            assert body != target
            body[i] ^= 1
        print('equal', len(body), base['digest'](body), 'fields', len(used)//4)
    assert seen == set(sizes.values()) and edges == {0x477e950, 0x477f040}
    assert fields == 141
    print('unmasked bytes and rejected flips', sum(sizes), 'fields', fields)


if __name__ == '__main__':
    compare()
