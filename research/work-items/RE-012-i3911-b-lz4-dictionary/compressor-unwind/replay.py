"""Offline #115 writer unwind comparison. No executable is run."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from struct import unpack_from, pack, iter_unpack
from subprocess import check_output
from tempfile import TemporaryDirectory
import json
import tarfile

import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError('assertions required')

here = Path(__file__).resolve().parent
prior = here.parent / 'compressor-placement'
probe = here.parents[1] / 'RE-002-node115-dep-vendored-crates-lz4-flex-proof/probe.rs'
archive = Path('work/lzproof/0.11.6.crate')
node = Path('artifacts/node/115/hl-node').read_bytes()
for data, expected in [
    (node, 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'),
    (archive.read_bytes(), '373f5eceeeab7925e0c1098212f2fbc4d416adec9d35051a6ab251e824c1854a'),
    (probe.read_bytes(), '0ecb29b37b3300cc68a2fabc5829da3c2e381fd4f039a9bda3cdc1f550ebae7a')
]:
    assert sha256(data).hexdigest() == expected
    print(expected)
print('RE-012 #3911 Linux x86-64 node115', elftools.__version__,
      check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
elf = ELFFile(BytesIO(node))
rows = json.loads((prior / 'records.json').read_text(encoding="utf-8"))

def build(extra=()):
    with TemporaryDirectory(dir='work') as tmp:
        with tarfile.open(archive) as src:
            src.extractall(tmp, filter='data')
        flags = ['rustc', '+1.95.0', '--edition=2021', '--crate-type=rlib',
                 '-Copt-level=3', '-Coverflow-checks=yes', '-Ccodegen-units=16', *extra]
        check_output(flags + ['--crate-name=lz4_flex', 'lz4_flex-0.11.6/src/lib.rs'] +
                     ['--cfg=feature="'+f+'"' for f in ('std','safe-encode','safe-decode','checked-decode')], cwd=tmp)
        check_output(flags + ['--extern=lz4_flex=liblz4_flex.rlib', probe], cwd=tmp)
        found = []
        for member in check_output(['ar','t','libprobe.rlib'], cwd=tmp, text=True).splitlines():
            if member.endswith('.o'):
                raw = check_output(['ar','p','libprobe.rlib',member], cwd=tmp)
                obj = ELFFile(BytesIO(raw))
                if all(obj.get_section_by_name(r['section']) for r in rows):
                    found.append(raw)
        result, = found
        return result

def compare():
    raw = build()
    assert raw == build()
    print('two identical objects', sha256(raw).hexdigest())
    obj = ELFFile(BytesIO(raw))
    frames = obj.get_section_by_name('.eh_frame').data()
    table = obj.get_section_by_name('.symtab')
    rels = obj.get_section_by_name('.rela.eh_frame')
    header = elf.get_section_by_name('.eh_frame_hdr')
    h = header['sh_addr']
    assert header.data()[:4] == bytes.fromhex('011b033b')
    index = {h+a:h+b for a,b in iter_unpack('<ii', header.data()[12:])}
    eh = elf.get_section_by_name('.eh_frame')
    base = eh['sh_addr']
    assert base == eh['sh_offset']
    cie = frames[:4+unpack_from('<I', frames)[0]]
    assert cie[4:17] == bytes.fromhex('00000000017a5200017810011b')
    assert cie == node[base:base+len(cie)]
    print('CIE', hex(base), cie.hex())
    before = total = 0
    text = elf.get_section_by_name(".text")
    seen = {}
    for row in rows:
        name = row['section']
        body = obj.get_section_by_name(name).data()
        assert body.hex() == row['raw']
        pc = int(row['start'], 16)
        start = pc - text["sh_addr"] + text["sh_offset"]
        assert sha256(node[start:start+len(body)]).hexdigest() == row['sha256']
        r, = [r for r in rels.iter_relocations()
              if obj.get_section(table.get_symbol(r['r_info_sym'])['st_shndx']).name == name]
        assert (r['r_info_type'], r['r_addend'], table.get_symbol(r['r_info_sym'])['st_value']) == (2,0,0)
        off = r['r_offset']-8
        size, back, zero, extent = unpack_from('<IIII', frames, off)
        assert (back, zero, extent) == (off+4, 0, len(body))
        src = frames[off:off+size+4]
        va = index[pc]
        assert base <= va <= base+eh['sh_size']-len(src)
        def place(c, p):
            return src[:4]+pack('<Ii',va+4-c,p-va-8)+src[12:]
        placed = place(base, pc)
        actual = node[va:va+len(src)]
        assert actual == placed and len(actual) == size+4
        seen[pc] = placed
        assert place(base+1, pc) != actual and place(base,pc+1) != actual
        for i in range(len(src)):
            bad = bytearray(placed)
            bad[i] ^= 1
            assert bad != actual
        equal = sum(a==b for a,b in zip(src,actual))
        before += equal
        total += len(src)
        print(hex(pc), extent, hex(va), hex(off), equal, len(src), src.hex(), actual.hex())
    assert total == 256
    assert seen[0x477e950] != seen[0x477f040]
    print("swapped driver FDEs rejected")
    print('FDE positions', before, total, 'wrong addresses rejected 8, bit flips rejected', total)

if __name__ == '__main__':
    compare()
