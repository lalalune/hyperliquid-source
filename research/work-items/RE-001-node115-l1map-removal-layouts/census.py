"""RE-001 #3906. Static #115 map removal and string search. MIT."""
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
WINDOW_PREFIX = 'node115-foundation-remove-layout-'
LEFT, RIGHT, TAG, OWNER, SEARCH = 0x3ce5a20, 0x3ce7940, 0x3ce7650, 0x3ce6720, 0x4558a10
FREE, MEMCMP, RESUME = 0x64df4a0, 0x64dfb50, 0x63f0a50
TARGETS = {
    LEFT: (711, 24, 'left', 'L1Map::remove address / nonzero field, staking',
           [(0x4221510, 0x422182c)], [0x39019f0, 0x45523a0, 0x3db4610, 0x3904b80, 0x45776e0, RESUME]),
    RIGHT: (711, 24, 'right', 'L1Map::remove address / nonzero field, bucket caller',
            [(0x422c960, 0x422ca8f)], [0x3903a70, 0x4559e70, 0x3daeee0, 0x3904b80, 0x457a350, RESUME]),
    TAG: (747, 20, 'tagged', 'L1Map::remove tagged oracle / four words',
          [(0x366e7a0, 0x366eb77), (0x366f900, 0x366fae6), (0x38ba5d0, 0x38bac82)],
          [0x3902270, 0x45511c0, 0x457b890, 0x3dac1e0, 0x39109c0, RESUME]),
    OWNER: (787, 32, 'owner', 'L1Map::remove String / owner',
            [(0x3c48b40, 0x3c49014)],
            [0x3901670, SEARCH, 0x4576aa0, FREE, 0x3dcc390, 0x3904b80, FREE, 0x3904b80, RESUME]),
    SEARCH: (706, 0, 'owner', 'VecDeque::binary_search_by String / owner',
             [(OWNER, 0x3ce6757), (0x3cc6780, 0x3cc688a)], [MEMCMP]*5),
}
nested.HERE = HERE
nested.WINDOW_PREFIX = WINDOW_PREFIX
nested.MATCHES = TARGETS


def build_delta(records, bodies_sha, census_sha):
    # SEARCH already has a rust-alloc registration in the top-level registry.
    assert [r['start'] for r in records] == list(TARGETS)
    delta = nested.build_delta(records[:-1], bodies_sha, census_sha)
    for w, row in zip(delta['windows'], records[:-1], strict=True):
        w['label'] = row['method'] + ' (layout witness)'
    return delta


def compile_layout(out, layout):
    out.mkdir()
    units = 8 if layout in ('owner', 'exported') else 16
    rust = ['rustc', '+1.95.0', '--target=x86_64-unknown-linux-gnu', '-Copt-level=3',
            '-Coverflow-checks=on', f'-Ccodegen-units={units}', '--out-dir', out,
            '-Csymbol-mangling-version=v0', '--edition=2024', '--cfg', layout]
    run(rust + ['--crate-type=lib', '-Clinker-plugin-lto', HERE / 'rows.rs'])
    run(rust + ['-Cllvm-args=-inline-threshold=275', '-Clto=thin', '-Cllvm-args=-import-instr-limit=100',
                '-Csave-temps', '--crate-type=cdylib', '--extern', f'rows={out}/librows.rlib', BASE / 'driver.rs'])
    result = {}
    for path in sorted(out.glob('driver.*.rcgu.o')):
        if not path.name.startswith(('driver.driver.', 'driver.rows.')):
            continue
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        assert obj['e_type'] == 'ET_REL' and obj['e_machine'] == 'EM_X86_64'
        for sym in obj.get_section_by_name('.symtab').iter_symbols():
            if sym['st_info']['type'] != 'STT_FUNC' or not sym['st_size']:
                continue
            sec = obj.get_section(sym['st_shndx'])
            assert not sym['st_value'] and sec.data_size == sym['st_size']
            result.setdefault(sym.name, []).append((obj, sym, sec))
    return result


def root(objects, layout):
    def accept(name):
        if layout == 'exported':
            return name == 'erase'
        if layout == 'owner':
            return name.endswith('5erase')
        return '5L1Map' in name and '6remove' in name and '16binary_search_by' not in name
    hit, = [s for name, syms in objects.items() if accept(name) for s in syms]
    return hit


def helper(objects, name, addr, frames, read):
    obj, sym, sec = objects[name][0]
    source = sec.data()
    target = read(addr, frames[addr]['end'] - addr)
    info = dict(start=addr, symbol=name, source_size=len(source), target_size=len(target),
                source_sha256=sha(source), target_sha256=sha(target))
    if len(source) == len(target):
        skip = set()
        fields = []
        relas = obj.get_section_by_name('.rela' + sec.name)
        for r in relas.iter_relocations() if relas else []:
            i = r['r_offset']
            assert r['r_info_type'] in (2, 4, 9) and r['r_addend'] == -4 and source[i:i+4] == bytes(4)
            skip.update(range(i, i+4))
            fields.append([i, r['r_info_type'], rel(target, i, addr)+4])
        diff = [i for i in range(len(source)) if i not in skip and source[i] != target[i]]
        if diff:
            fields = [[i, kind] for i, kind, _ in fields]
        info.update(fields=fields, outside_differences=len(diff), first=diff[:5],
                    raw_equal=sum(a == b for a, b in zip(source, target)))
    if addr == 0x3904b80:
        assert info['outside_differences'] == 770
    elif addr == 0x39109c0:
        assert (len(source), len(target)) == (958, 938)
    else:
        assert info['outside_differences'] == 0
    print('support', hex(addr), len(source), len(target), info.get('outside_differences', 'extent'), flush=True)
    return info


def compare(out, frames, read, decoder, text):
    out.mkdir()
    blob, rows = b'', []
    for addr, (size, _, layout, label, callers, dests) in TARGETS.items():
        if addr == SEARCH:
            (obj, sym, sec), = objects[search]
        else:
            objects = compile_layout(out/layout, layout)
            obj, sym, sec = root(objects, layout)
        code = sec.data()
        frame = frames[addr]
        assert frame['end'] == addr + size and len(code) == size
        assert text['sh_addr'] <= addr < addr + size <= text['sh_addr'] + text.data_size
        target = read(addr, size)
        for caller, site in callers:
            assert caller <= site <= frames[caller]['end'] - 5
            call = {i.address: i for i in decoder.disasm(read(caller, site+5-caller), caller)}[site]
            assert call.bytes[0] == 0xe8 and rel(call.bytes, 1, site)+4 == addr
            print('caller', hex(caller), hex(site), call.bytes.hex(), '->', hex(addr), flush=True)
        roles = ['6remove', '16binary_search_by', '9from_iter', '10dying_next', '9wrap_copy', '_Unwind_Resume']
        if addr == TAG:
            roles[2:5] = [roles[4], roles[2], roles[3]]
        elif addr == OWNER:
            roles[2:5] = ['9wrap_copy', '_rjem_sdallocx', '9from_iter', '10dying_next',
                          '_rjem_sdallocx', '10dying_next']
        elif addr == SEARCH:
            roles = ['memcmp'] * 5
        expected = [(9 if d in (FREE, MEMCMP) else 4, role, d)
                    for role, d in zip(roles, dests, strict=True)]
        fields, names = nested.prior.extract(obj, sec, expected, read)
        if addr == OWNER:
            search = names[1]
            assert names[5] == names[7]
        helpers = [helper(objects, name, d, frames, read) for d, name in dict(zip(dests, names)).items()
                   if d not in (SEARCH, FREE, RESUME, MEMCMP)]
        insns = list(decoder.disasm(target, addr))
        assert sum(i.size for i in insns) == size
        for f, d in zip(fields, dests, strict=True):
            ins, = [i for i in insns if i.address + i.size == addr + f['offset'] + 4]
            assert ins.bytes[:-4] == (b'\xff\x15' if d in (FREE, MEMCMP) else b'\xe8') or (
                addr == OWNER and d == FREE and ins.bytes[:-4] == b'\x48\x8b\x2d')
            print(' ', hex(ins.address), ins.bytes.hex(), '->', hex(d), flush=True)
        if addr == OWNER:
            assert [(i.address-addr, i.op_str) for i in insns if i.mnemonic == 'call' and i.op_str == 'rbp'] == [(0x294, 'rbp')]
        equal = nested.prior.equal
        assert equal(addr, target, code, fields, dests)
        for bad in [target[1:], target+b'\0', read(addr+1, size)]:
            assert not equal(addr, bad, code, fields, dests)
        for j in range(len(dests)):
            wrong = dests.copy()
            wrong[j] += 8
            assert not equal(addr, target, code, fields, wrong)
        if addr in (LEFT, RIGHT):
            peer = RIGHT if addr == LEFT else LEFT
            assert not equal(addr, target, code, fields, TARGETS[peer][-1])
        for i in range(size):
            bad = bytearray(target)
            bad[i] ^= 1
            assert not equal(addr, bad, code, fields, dests)
        raw = sum(x == y for x, y in zip(target, code))
        print(hex(addr), label, raw, '/', size, 'raw, equal outside', len(fields),
              'fields. Rejected short, long, shifted, wrong destination and', size, 'bit flips', flush=True)
        rows.append(dict(start=addr, end=addr+size, frame=frame, symbol=sym.name, method=label,
                         status='relocation-qualified', source_length=size, source_offset=len(blob),
                         source_body_sha256=sha(code), target_body_sha256=sha(target), raw_equal=raw,
                         destinations=dests, symbols=names, callers=callers, helpers=helpers, relocations=fields,
                         unwind=nested.unwind(obj, sym, frame, read)))
        blob += code
    assert rows[0]['symbol'] != rows[1]['symbol'] and blob[:711] == blob[711:1422]
    for left, right in zip(rows[0]['helpers'], rows[1]['helpers'], strict=True):
        assert left['source_sha256'] == right['source_sha256'] and left['fields'] == right['fields']
    if out.name == 'first':
        _, _, extra = root(compile_layout(out/'exported', 'exported'), 'exported')
        neg = extra.data()
        print('exported control', len(neg), sha(neg), neg[730:733].hex(), flush=True)
        assert len(neg) == 790 and neg[730:733].hex() == '4c89f0'
        owner = next(row for row in rows if row['start'] == OWNER)['source_offset']
        assert neg[:730] == blob[owner:owner+730] and neg[733:] == blob[owner+730:owner+787]
    return blob, rows


def main():
    if not __debug__:
        raise SystemExit('Assertions required')
    sys.path.insert(0, 'tools')
    from fde_extents import eh_frame_records
    image = Path('artifacts/node/115/hl-node').read_bytes()
    assert sha(image) == SHA
    print('RE-001 #3906 Linux x86-64 node #115', SHA, sys.version.split()[0],
          'capstone', capstone.__version__, 'pyelftools', elftools.__version__, flush=True)
    run(['rustc', '+1.95.0', '-Vv'])
    elf = ELFFile(io.BytesIO(image))
    frames = {f['start']: f for f in eh_frame_records(image)[1]}

    def read(addr, size):
        offset, = elf.address_offsets(addr, size)
        return image[offset:offset+size]

    slot, = [r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
             if r['r_offset'] == MEMCMP]
    assert slot['r_info_type'] == 6 and not slot['r_addend']
    assert elf.get_section_by_name('.dynsym').get_symbol(slot['r_info_sym']).name == 'memcmp'
    print('GLOB_DAT', hex(MEMCMP), 'memcmp', flush=True)
    for slot, dest in [(FREE, 0x635de30), (0x64efa28, 0x5cad7b0)]:
        r, = [r for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_offset'] == slot]
        assert r['r_info_type'] == 8 and r['r_addend'] == dest
    stub = read(RESUME, 6)
    assert stub[:2] == b'\xff\x25' and rel(stub, 2, RESUME)+4 == 0x64ee178
    resume, = [r for r in elf.get_section_by_name('.rela.plt').iter_relocations()
               if r['r_offset'] == 0x64ee178]
    assert resume['r_info_type'] == 7
    assert elf.get_section_by_name('.dynsym').get_symbol(resume['r_info_sym']).name == '_Unwind_Resume'
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for path in [HERE / 'rows.rs', BASE / 'driver.rs', PRIOR, nested.PRIOR,
                 Path('src/node115-base/src/l1_map.rs')]:
        print(path, sha(path.read_bytes()), flush=True)
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        first, second = [compare(Path(tmp) / part, frames, read, decoder,
                                 elf.get_section_by_name('.text')) for part in ('first', 'second')]
        assert first == second
    blob, rows = first
    doc = json.dumps(dict(target_sha256=SHA, records=rows), indent=2)+'\n'
    for name, data in [('census.json', doc.encode()), ('bodies.bin', blob)]:
        if '--write' in sys.argv:
            (HERE / name).write_bytes(data)
        assert data == (HERE / name).read_bytes()
        print('two builds agree', name, sha(data), flush=True)


if __name__ == '__main__':
    main()
