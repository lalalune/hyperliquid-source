"""Check the shared demotion collector and iterator specialization. MIT."""
from pathlib import Path
from hashlib import sha256
import subprocess
import sys
import tempfile

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / 'duration-flat-insert'))
from check import extract, compare, lines, decode, validate, verify_calls, show

assert __debug__
collect, reserve, step = 0x3dac1e0, 0x43bd910, 0x39109c0
for tool in ('rustc', 'objdump', 'nm', 'readelf'):
    print(lines(tool, '--version')[0])
for src in (here.parent / 'duration-demotion-link/demote.rs', here.parent / 'duration-collector/collector.rs',
            here.parent / 'duration-flat-insert/check.py'):
    print(src.name, sha256(src.read_bytes()).hexdigest())
for start, site in [(0x3cc83c0, 0x3cc8483), (0x3ce7650, 0x3ce7844)]:
    caller = decode(start)
    validate(caller, collect, [site-start])
    show([i for i in caller if site-160 <= i.address <= site+40])
validate(decode(collect), step, [0x126, 0x1e6, 0x255, 0x286, 0x2d6])
verify_calls({0x64df498: 0x141e264, 0x64df480: 0x6355830, 0x64df4c0: 0x1680cab,
              0x64df4a0: 0x635de30, 0x64df830: 0x1680c10})


def build():
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        cmd = ['rustc', '--edition=2021', '--crate-type=cdylib', '-O', '-Clto=thin',
               '-Ccodegen-units=2', '--emit=obj']
        print(*cmd, 'demote.rs')
        subprocess.run([*cmd, '--out-dir', tmp, here.parent / 'duration-demotion-link/demote.rs'], check=True)
        defs = [(o, l.split()[-1], int(l.split()[1], 16)) for o in Path(tmp).glob('*.o')
                for l in lines('nm', '-S', o) if ' T ' in l or ' t ' in l]
        (obj, root, _), = [r for r in defs if r[1] == 'demote']
        stub = extract(obj, root)
        print('entry', stub)
        assert stub[1] == bytes.fromhex('e900000000') and len(stub[2]) == 1
        name = stub[2][0][2]
        assert 'SpecFromIterNested' in name and stub[2][0][:2] == (1, 'R_X86_64_PLT32')
        result = {}
        for addr, token in [(collect, name), (reserve, 'do_reserve_and_handle')]:
            (obj, sym, _), = [r for r in defs if token in r[1]]
            result[addr] = extract(obj, sym)
        (obj, sym, size), = [r for r in defs if 'dying_next' in r[1]]
        # Local references use section symbols in this partition.
        section = '.text.' + sym
        assert size == 938
        assert all(result[collect][2][j][2] == section for j in (2, 3, 5, 7, 11))
        assert any(o == obj and label == name for o, label, _ in defs)
        image = obj.read_bytes()
        ranges = {r[1]: (int(r[5], 16), int(r[2], 16))
                  for l in lines('objdump', '-h', obj) if (r := l.split()) and r[0].isdigit()}

        def read(label):
            p, n = ranges[label]
            return image[p:p+n]

        def fields(label):
            return [l.split() for l in lines('objdump', '-r', '-j', label, obj)
                    if 'R_X86_64_' in l]

        assert len(read(section)) == size
        refs = []
        for offset, kind, expression in fields(section):
            label, addend = expression.rsplit('-', 1)
            assert int(addend, 16) == 4
            body = path = None
            if kind == 'R_X86_64_PC32':
                body = read(label)
                (pos, typ, string), = fields(label)
                assert int(pos, 16) == 0 and typ == 'R_X86_64_64'
                path = read(string).split(b'\0', 1)[0] + b'\0'
            refs.append((int(offset, 16), kind, label, body, path))
        result[step] = section, read(section), refs
        return result


built = build()
assert built == build()
error = ('handle_error', 0x64df498)
advance = ('dying_next', step)
panic = ('panic_in_cleanup', 0x64df4c0)
resume = ('_Unwind_Resume', 0x63f0a50)
compare(collect, built, [error, ('malloc', 0x64df480), advance, advance,
                         ('do_reserve_and_handle', reserve), advance, panic, advance,
                         panic, ('sdallocx', 0x64df4a0), resume, advance, resume, panic])
compare(reserve, built, [error, ('finish_grow', 0x43bd550), error])

release = ('sdallocx', 0x64df4a0)
fail = ('unwrap_failed', 0x64df830)
compare(step, built, [release]*4 + [('Lanon.', 0x646ebc0), fail, ('Lanon.', 0x646ec38), fail])
