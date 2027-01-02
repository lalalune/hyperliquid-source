"""RE-001 #3906. Static #115 borrowed lookup and deque searches. MIT."""
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
ITEMS = Path('research/work-items')
BASE = ITEMS / 'RE-001-node115-l1map-payload-inserts'
PRIOR = ITEMS / 'RE-001-node115-l1map-nested-rows/census.py'
spec = importlib.util.spec_from_file_location('nested', PRIOR)
nested = importlib.util.module_from_spec(spec)
spec.loader.exec_module(nested)
sha, run, rel = nested.sha, nested.run, nested.rel
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
VENDOR = Path('src/node115-l1-block-number-precompile/vendor/bytes-1.11.1')
WINDOW_PREFIX = 'node115-foundation-borrowed-lookup-'
LOOKUP, TEXT, PAIR = 0x3cc63e0, 0x4556060, 0x455c7d0
MEMCMP = 0x64dfb50
WIDE, NARROW = 0x3cc6240, 0x3cc68e0
TAGGED = {WIDE: [0x35bf030, 0x4558710], NARROW: [0x35bde50, 0x455bfa0]}
TARGETS = {
    WIDE: (169, 0x38b97a0, 0x38b9c9a, 'L1Map tagged lookup with 56-byte value'),
    NARROW: (172, 0x38b97a0, 0x38b9808, 'L1Map tagged lookup with 40-byte value'),
    LOOKUP: (350, 0x4491460, 0x44915f2, 'L1Map string lookup with borrowed key'),
    TEXT: (627, LOOKUP, 0x3cc64e0, 'VecDeque::binary_search_by borrowed string, 48-byte row'),
    PAIR: (848, 0x3cda570, 0x3cda6e3, 'VecDeque::binary_search_by Bytes and u64, 88-byte row'),
}
nested.HERE = HERE
nested.WINDOW_PREFIX = WINDOW_PREFIX
nested.MATCHES = {a: (n, 0, []) for a, (n, *_) in TARGETS.items()}


nested.MATCHES.update({a: (n, 0, []) for a, n in [
    (0x35bf030, 338), (0x35bde50, 338), (0x4558710, 761), (0x455bfa0, 743)
]})


def build_delta(records, bodies_sha, census_sha):
    delta = nested.build_delta(records, bodies_sha, census_sha)
    for w, row in zip(delta['windows'], records, strict=True):
        w['label'] = row['method'] + ' (layout witness)'
        if row['start'] in (TEXT, PAIR):
            w.update(dependency='rust-alloc', source_kind='sysroot-crate rebuild')
    return delta


def build(out):
    out.mkdir()
    rust = ['rustc', '+1.95.0', '--target=x86_64-unknown-linux-gnu', '-Copt-level=3',
            '-Coverflow-checks=on', '-Ccodegen-units=16', '--out-dir', out,
            '-Csymbol-mangling-version=v0']
    lib = ['--crate-type=lib', '-Clinker-plugin-lto']
    run(rust + lib + ['--edition=2021', '--crate-name', 'bytes', '--cfg', 'feature="std"',
                      VENDOR / 'src/lib.rs'])
    rust += ['--edition=2024']
    rows = ['--crate-name', 'rows', '--extern', f'bytes={out}/libbytes.rlib', HERE / 'rows.rs']
    run(rust + lib + rows)
    link = ['-Cllvm-args=-inline-threshold=275', '-Clto=thin', '-Cllvm-args=-import-instr-limit=100']
    run(rust + link + ['-Csave-temps', '--crate-type=cdylib', f'-Ldependency={out}', '--extern',
                       f'rows={out}/librows.rlib', BASE / 'driver.rs'])
    if out.name == 'first':
        run(rust + link + ['--test'] + rows)
        run([out / 'rows', '--test-threads=1'])
    result = {}
    for path in sorted(out.glob('driver.rows.*.rcgu.o')):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        if not (obj['e_type'] == 'ET_REL' and obj['e_machine'] == 'EM_X86_64'):
            raise AssertionError()
        for sym in obj.get_section_by_name('.symtab').iter_symbols():
            if sym['st_info']['type'] != 'STT_FUNC' or not sym['st_size']:
                continue
            name = sym.name
            if name in ('wide', 'narrow', 'lookup'):
                addr = {'wide': WIDE, 'narrow': NARROW, 'lookup': LOOKUP}[name]
            elif '18ReferenceOracleKey' in name and ('16binary_search_by' in name or '11search_tree' in name):
                if not (('Ayj7_' in name) != ('Ayj5_' in name)):
                    raise AssertionError()
                addr = TAGGED[WIDE if 'Ayj7_' in name else NARROW][int('16binary_search_by' in name)]
            elif '9vec_deque' in name and '16binary_search_by' in name:
                if not (('6lookup' in name) != ('9composite' in name)):
                    raise AssertionError()
                addr = TEXT if '6lookup' in name else PAIR
            else:
                continue
            section = obj.get_section(sym['st_shndx'])
            if not (not sym['st_value'] and section.data_size == sym['st_size']):
                raise AssertionError()
            if not (addr not in result):
                raise AssertionError()
            result[addr] = obj, sym, section
    if not (result.keys() == nested.MATCHES.keys()):
        raise AssertionError()
    return result


def compare(objects, frames, read, decoder, text):
    blob, rows = b'', []
    for addr, (size, caller, site, label) in TARGETS.items():
        obj, sym, sec = objects[addr]
        code = sec.data()
        frame = frames[addr]
        if not (frame['end'] == addr + size and len(code) == size):
            raise AssertionError()
        if not (text['sh_addr'] <= addr < addr + size <= text['sh_addr'] + text.data_size):
            raise AssertionError()
        target = read(addr, size)
        callers = [(caller, site)]
        if addr == NARROW:
            callers.append((0x38ba5d0, 0x38babfb))
        for caller, site in callers:
            if not (caller <= site <= frames[caller]['end'] - 5):
                raise AssertionError()
            call = {i.address: i for i in decoder.disasm(read(caller, site+5-caller), caller)}[site]
            if not (call.bytes[0] == 0xe8 and rel(call.bytes, 1, site)+4 == addr):
                raise AssertionError()
            print('caller', hex(caller), hex(site), call.bytes.hex(), '->', hex(addr))
        expected = [(9, 'memcmp', MEMCMP)]
        helpers = []
        if addr in TAGGED:
            expected = []
            for va in TAGGED[addr]:
                obj2, sym2, sec2 = objects[va]
                expected.append((4, sym2.name, va))
                n = nested.MATCHES[va][0]
                if not (frames[va]['end'] == va+n):
                    raise AssertionError()
                if not (obj2.get_section_by_name('.rela'+sec2.name) is None):
                    raise AssertionError()
                body = sec2.data()
                if not (len(body) == n and body == read(va, n)):
                    raise AssertionError()
                if not (sum(i.size for i in decoder.disasm(body, va)) == n):
                    raise AssertionError()
                print('supporting helper', hex(va), n, 'raw equal', sha(body))
                helpers.append(dict(frame=frames[va], symbol=sym2.name, raw_equal=n, sha256=sha(body),
                                    unwind=nested.unwind(obj2, sym2, frames[va], read)))
        elif addr == LOOKUP:
            expected.append((4, objects[TEXT][1].name, TEXT))
        else:
            expected *= 5
        fields, names = nested.prior.extract(obj, sec, expected, read)
        insns = list(decoder.disasm(target, addr))
        if not (sum(i.size for i in insns) == size):
            raise AssertionError()
        calls = [i for i in insns if i.mnemonic == 'call']
        dests = [d for _, _, d in expected]
        for f, ins, d in zip(fields, calls, dests, strict=True):
            if not (ins.address + ins.size == addr + f['offset'] + 4):
                raise AssertionError()
            if not (ins.bytes[:-4] == (b'\xe8' if d != MEMCMP else b'\xff\x15')):
                raise AssertionError()
            print(' ', hex(ins.address), ins.bytes.hex(), '->', hex(d))
        equal = nested.prior.equal
        if not (equal(addr, target, code, fields, dests)):
            raise AssertionError()
        for bad in [target[1:], target+b'\0', read(addr+1, size)]:
            if not (not equal(addr, bad, code, fields, dests)):
                raise AssertionError()
        if not (not equal(addr, target, code, fields, [dests[0]+8, *dests[1:]])):
            raise AssertionError()
        for i in range(size):
            bad = bytearray(target)
            bad[i] ^= 1
            if not (not equal(addr, bad, code, fields, dests)):
                raise AssertionError()
        raw = sum(x == y for x, y in zip(target, code))
        print(hex(addr), label, raw, '/', size, 'raw, equal outside', len(fields),
              'fields. Rejected short, long, shifted, wrong destination and', size, 'bit flips')
        rows.append(dict(start=addr, end=addr+size, frame=frame, symbol=sym.name, method=label,
                         status='relocation-qualified', source_length=size, source_offset=len(blob),
                         source_body_sha256=sha(code), target_body_sha256=sha(target), raw_equal=raw,
                         destinations=dests, symbols=names, callers=callers, helpers=helpers, relocations=fields,
                         unwind=nested.unwind(obj, sym, frame, read)))
        blob += code
    return blob, rows


def main():
    if not __debug__:
        raise SystemExit('Assertions required')
    sys.path.insert(0, 'tools')
    from fde_extents import eh_frame_records
    image = Path('artifacts/node/115/hl-node').read_bytes()
    if not (sha(image) == SHA):
        raise AssertionError()
    print('RE-001 #3906 Linux x86-64 node #115', SHA, sys.version.split()[0],
          'capstone', capstone.__version__, 'pyelftools', elftools.__version__)
    run(['rustc', '+1.95.0', '-Vv'])
    elf = ELFFile(io.BytesIO(image))
    frames = {f['start']: f for f in eh_frame_records(image)[1]}

    def read(addr, size):
        offset, = elf.address_offsets(addr, size)
        return image[offset:offset+size]

    slot, = [r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
             if r['r_offset'] == MEMCMP]
    if not (slot['r_info_type'] == 6 and not slot['r_addend']):
        raise AssertionError()
    if not (elf.get_section_by_name('.dynsym').get_symbol(slot['r_info_sym']).name == 'memcmp'):
        raise AssertionError()
    print('GLOB_DAT', hex(MEMCMP), 'memcmp')
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for path in [HERE / 'rows.rs', BASE / 'driver.rs', PRIOR, nested.PRIOR,
                 VENDOR / 'Cargo.toml', *sorted(VENDOR.glob('src/**/*.rs'))]:
        print(path, sha(path.read_bytes()))
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        first, second = [compare(build(Path(tmp) / part), frames, read, decoder,
                                 elf.get_section_by_name('.text')) for part in ('first', 'second')]
        if not (first == second):
            raise AssertionError()
    blob, rows = first
    doc = json.dumps(dict(target_sha256=SHA, records=rows), indent=2)+'\n'
    for name, data in [('census.json', doc.encode()), ('bodies.bin', blob)]:
        if '--write' in sys.argv:
            (HERE / name).write_bytes(data)
        if not (data == (HERE / name).read_bytes()):
            raise AssertionError()
        print('two builds agree', name, sha(data))


if __name__ == '__main__':
    main()
