#!/usr/bin/env python3
"""MIT. Place the archive point result frame without reading the proposed records."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from io import BytesIO
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
PC = 0x2a978d0
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
OBJECT = '007fca42a804648dbbc8710b9b11140c2c329a5a9bf9d5645329fe97d7a63783'
BUILD = '965d6c85c141a3e5849ab357e861d0022e3a524d261d2c7b307a6e927b3be80e'
LINKER = '91ed5cecafb14d51a9687195e482fc71118892648024d4246b600902b749b4e8'


def digest(data):
    return sha256(data).hexdigest()


def load(name, path, expected):
    source = HERE.parent / path
    assert digest(source.read_bytes()) == expected
    spec = spec_from_file_location(name, source)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def encode(doc):
    return (json.dumps(doc, sort_keys=True, indent=2) + '\n').encode()


def extract(folder, lib):
    # Only the fresh Rust function and its independent ELF sections are inputs.
    found = []
    for obj in sorted(folder.glob('point_result.point_result.*rcgu.o')):
        blob = obj.read_bytes()
        elf = ELFFile(BytesIO(blob))
        assert elf['e_type'] == 'ET_REL' and elf['e_machine'] == 'EM_X86_64'
        syms = elf.get_section_by_name('.symtab')
        for sym in syms.iter_symbols():
            if sym['st_info']['type'] != 'STT_FUNC' or not isinstance(sym['st_shndx'], int):
                continue
            if 'Result$LT$point_result..rows..BlockAndReceipts$C$point_result..ReaderError' in sym.name:
                found.append((digest(blob), elf, sym))
    (obj_hash, elf, sym), = found
    assert obj_hash == OBJECT and sym['st_value'] == 0
    sec = elf.get_section(sym['st_shndx'])
    code = sec.data()
    assert len(code) == sym['st_size'] == 792 and sec.name == '.text.' + sym.name
    names = [lib.EH, '.gcc_except_table.' + sym.name]
    sections = {n: elf.get_section_by_name(n) for n in names}
    refs = {n: [] for n in names}
    for name in names:
        rela = elf.get_section_by_name('.rela' + name)
        if rela is None:
            continue
        assert elf.get_section(rela['sh_info']).name == name
        table = elf.get_section(rela['sh_link'])
        for r in rela.iter_relocations():
            s = table.get_symbol(r['r_info_sym'])
            assert s['st_value'] == 0
            label = s.name or elf.get_section(s['st_shndx']).name
            refs[name].append(dict(offset=r['r_offset'], kind=r['r_info_type'],
                                   addend=r['r_addend'], symbol=label))
    model = SimpleNamespace(names={PC: sec.name}, sections=sections, refs=refs, code=lambda pc: code)
    src = lib.extract(model, PC)
    src.update(object_sha256=obj_hash, code_sha256=digest(code))
    return src


def check(image, lib, src):
    elf = ELFFile(BytesIO(image))
    sections = {}
    for name in (lib.EH, lib.GCC, lib.HDR):
        sec = elf.get_section_by_name(name)
        assert sec['sh_addr'] == sec['sh_offset']
        sections[name] = sec['sh_addr'], sec.data()
    outputs, proofs = lib.generate(sections, {PC: src})
    assert [(n, len(b)) for _, n, _, b in outputs] == [(lib.EH, 120), (lib.GCC, 92)]
    proof = proofs[hex(PC)]
    assert len(proof['rejected_witness_changes']) == 3
    print('Neighbors', hex(proof['left']['va']), hex(proof['right']['va']),
          'tables', hex(proof['left']['table']), hex(proof['right']['table']))
    # Invert the two measured intervals and independently repeat address resolution.
    altered = {k: (a, bytearray(b)) for k, (a, b) in sections.items()}
    for _, name, va, data in outputs:
        addr, buf = altered[name]
        for i in range(len(data)):
            buf[va-addr+i] ^= 0xff
    assert lib.generate(altered, {PC: src}) == (outputs, proofs)
    print('Identical prediction with all 212 comparison bytes inverted')
    print('Rejected changed preceding CIE distance, preceding table and next table pointer')
    payload, rows, results = bytearray(), [], []
    for pc, name, va, data in outputs:
        assert pc == PC
        actual = image[va:va+len(data)]
        assert data == actual
        for i in range(len(data)):
            bad = bytearray(data)
            bad[i] ^= 1
            assert bad != actual
        assert data[:-1] != actual and data + bytes(1) != actual
        assert all(image[va+j:va+j+len(data)] != data for j in (-1, 1))
        frame = name == lib.EH
        original = bytes.fromhex(src['raw' if frame else 'lsda'])
        changed = [i for i, (x, y) in enumerate(zip(original, actual, strict=True)) if x != y]
        if frame:
            cie, tab = proof['cie'], proof['predicted_table']
            assert lib.place(src, va, cie+4, tab) != actual
            assert lib.place(dict(src, pc=PC+1), va, cie, tab) != actual
            assert lib.place(src, va, cie, tab+4) != actual
            assert len(changed) == 11
        else:
            assert not changed
        source = dict(path=REL+'/unwind.bin', encoding='binary', offset=len(payload),
                      length=len(data), body_sha256=digest(data))
        payload.extend(data)
        role = 'FDE' if frame else 'LSDA'
        rows.append(dict(id=f'node115-storage-point-result-{role.lower()}-{va:x}',
                         label=f'Archive point result drop {role} ({PC:#x})',
                         component='storage', dependency='rust-core', target='node115',
                         address=va, section=name, size=len(data), source=source,
                         source_kind='Rust 1.95.0 post-ThinLTO archive point result drop glue',
                         boundary_basis='Complete compiler record bounded by adjacent indexed frames'
                         if frame else 'Complete compiler section between neighboring exception tables',
                         evidence=REL+'/records.json', target_body_sha256=digest(actual), relocations=None))
        results.append(dict(section=name, address=va, original_differences=changed,
                            target_hex=actual.hex(), placed_hex=data.hex(), byte_flips=len(data)))
        print(f'{name} {va:#x}..{va+len(data):#x} raw {len(data)-len(changed)} placed {len(data)}/{len(data)}')
    print('Rejected 212 byte flips, 4 cuts/extensions, 4 address shifts and 3 changed frame bindings')
    return bytes(payload), rows, dict(witnesses=proofs, comparisons=results)


def main():
    if not __debug__ or sys.argv[1:] not in ([], ['--record']):
        raise SystemExit('use ordinary Python and optionally --record')
    build = load('point_build', 'RE-009-node115-i3910-step2-a/build.py', BUILD)
    linker = load('snapshot_linker', 'RE-012-node115-i3921-snapshot-unwind/verify.py', LINKER)
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    os.environ.update(CARGO_NET_OFFLINE='true', RUSTUP_AUTO_INSTALL='0', CARGO_BUILD_JOBS='1')
    version = subprocess.check_output(['rustc', '+1.95.0', '-vV'], text=True).strip()
    print(HERE.name, 'Linux x86-64 node #115', SHA)
    print(version)
    base = ROOT / 'work/i3910-point-unwind'
    base.mkdir(parents=True, exist_ok=True)
    inputs = {}
    files = [build.TX, build.SHIM, build.BLOCK, build.ROW, build.READER, build.HERE/'point.rs']
    for crate in (build.ANYHOW, build.ONCE):
        files.extend(sorted((crate/'src').rglob('*.rs')))
    for f in files:
        inputs[str(f.relative_to(ROOT))] = digest(f.read_bytes())
    for i in range(2):
        with tempfile.TemporaryDirectory(dir=base) as tmp:
            build.build(Path(tmp))
            current = extract(Path(tmp), linker)
            print('Build', i+1, current['object_sha256'])
            if i:
                assert src == current
            src = current
    image = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    assert digest(image) == SHA
    data, rows, report = check(image, linker, src)
    report.update(artifact_sha256=SHA, inputs=inputs, rustc=version, source=src,
                  build_sha256=BUILD, linker_sha256=LINKER)
    for f, b in [('records.json', encode(report)), ('unwind.bin', data),
                 ('candidates.json', encode(dict(schema_version=1, windows=[], data_windows=rows)))]:
        if sys.argv[1:]:
            (HERE/f).write_bytes(b)
        assert (HERE/f).read_bytes() == b
        print(f, digest(b))
    print('PASS 2 rust-core data windows, 212 bytes, no code or CIE counted')


if __name__ == '__main__':
    main()
