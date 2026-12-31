"""RE-001. Compare two complete Rust functions. No executable is linked."""
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from runpy import run_path
from struct import pack_into, unpack_from
from subprocess import check_output
from tempfile import TemporaryDirectory
from elftools.elf.elffile import ELFFile

here = Path(__file__).resolve().parent
lib = run_path(str(here.parent / 'i11358-referrer-storage/replay.py'))
elf, frame, bodies, show, slots = (lib[k] for k in 'elf frame bodies show slots'.split())
print(lib['digest'], flush=True)
for f in (0x46a788, 0x677bc, 0x465c94):
    frame(0xca6ed8 + f)

parent, guard, step, value = 0x247cc70, 0x2433140, 0x2441cc0, 0x24389b0
for name, addr in [('dep-rust-alloc-02', step), ('dep-rust-core-02', value),
                   ('dep-rust-core-01', 0x1680cab), ('harness-rematch-05', guard)]:
    records = json.loads(Path('research/byte-windows', name+'.json').read_bytes())['windows']
    rec, = [r for r in records if r['start'] == addr]
    data = elf[addr-4096:rec['end']-4096]
    assert sha256(data).hexdigest() == rec['target_body_sha256']
    print(hex(addr), rec['target_body_sha256'], flush=True)
    if addr == step:
        src = rec['source']
        offset = src['offset']
        assert Path(src['path']).read_bytes()[offset:offset+src['length']] == bodies[step] == data
assert slots[0x64df4c0] == 0x1680cab
plt = elf[0x63efa50:0x63efa56]
assert plt[:2] == b'\xff\x25' and 0x63f0a56 + unpack_from('<i', plt, 2)[0] == 0x64ee178
target = ELFFile(BytesIO(elf))
rela = target.get_section_by_name('.rela.plt')
jump, = [r for r in rela.iter_relocations() if r['r_offset'] == 0x64ee178]
assert jump['r_info_type'] == 7
assert target.get_section(rela['sh_link']).get_symbol(jump['r_info_sym']).name == '_Unwind_Resume'
print('PLT', plt.hex(), '64ee178 _Unwind_Resume; GOT 64df4c0 -> 1680cab', flush=True)

version = check_output(['rustc', '+1.95.0', '-Vv'], text=True)
assert '59807616e1fa2540724bfbac14d7976d7e4a3860' in version
print(version.strip(), flush=True)


def compile_pair(threshold):
    with TemporaryDirectory(dir='work') as temp:
        obj = Path(temp)/'probe.o'
        check_output(['rustc', '+1.95.0', '--edition=2024', '-O', '-Ccodegen-units=1',
                      '-Coverflow-checks=yes', f'-Cllvm-args=-inline-threshold={threshold}',
                      '--emit=obj', 'probe_map.rs', '-o', obj.resolve()], cwd=here)
        code = ELFFile(BytesIO(obj.read_bytes()))
    symbols = code.get_section_by_name('.symtab')
    result = {}
    for sym in symbols.iter_symbols():
        if sym['st_info']['type'] != 'STT_FUNC' or 'probe_map..Choice' not in sym.name:
            continue
        if 'DropGuard' in sym.name:
            addr = guard
        elif 'BTreeMap' in sym.name:
            addr = parent
        else:
            continue
        section = code.get_section(sym['st_shndx'])
        assert addr not in result and sym['st_value'] == 0 and sym['st_size'] == section.data_size
        fields = []
        for r in code.get_section_by_name('.rela'+section.name).iter_relocations():
            s = symbols.get_symbol(r['r_info_sym'])
            name = s.name or code.get_section(s['st_shndx']).name
            fields.append((r['r_offset'], r['r_info_type'], r['r_addend'], name))
        result[addr] = sym.name, section.data(), fields
    return result


def place(addr, data, fields, corrupt=-1):
    out = bytearray(data)
    links = []
    for j, (pos, typ, addend, name) in enumerate(fields):
        destination, = [a for token, a in [('10dying_next', step), ('DropGuard', guard),
                          ('drop_in_place$LT$probe_map..Choice', value),
                          ('_Unwind_Resume', 0x63f0a50), ('panic_in_cleanup', 0x64df4c0)]
                        if token in name]
        assert typ == (9 if destination == 0x64df4c0 else 4)
        assert addend == -4 and out[pos:pos+4] == bytes(4)
        assert out[pos-1] == 0xe8 if typ == 4 else out[pos-2:pos] == b'\xff\x15'
        links.append(destination)
        pack_into('<i', out, pos, destination + addend - addr - pos + (j == corrupt))
    return out, links


pair = compile_pair(75)
assert pair == compile_pair(75)
negative = compile_pair(100)
for a, expected in [(parent, [step, value, step, guard, 0x63f0a50, 0x64df4c0]),
                    (guard, [step, value, step])]:
    name, data, fields = pair[a]
    original = bodies[a]
    assert len(data) == len(original) != len(negative[a][1])
    print(name, sha256(data).hexdigest(), data.hex(), flush=True)
    show(a, a+len(data))
    placed, links = place(a, data, fields)
    assert links == expected and placed == original
    for j, field in enumerate(fields):
        print(*field, hex(links[j]), flush=True)
        assert place(a, data, fields, j)[0] != original
    print(hex(a), 'raw', sum(x == y for x,y in zip(data,original)), 'stable',
          len(data)-4*len(fields), 'placed', len(data), 'corruptions rejected',
          len(fields), 'threshold100 extent', len(negative[a][1]), flush=True)
