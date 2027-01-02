"""Build and link the alloc search twice. Compare entire #115 FDE."""
import json
import sys
from hashlib import sha256
from pathlib import Path
from subprocess import check_output
from tempfile import TemporaryDirectory

sys.dont_write_bytecode = True
sys.path.insert(0, 'tools')
import staking_validator_snapshot115 as elf

here = Path(__file__).resolve().parent
source = here / 'search.rs'
digest = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
start, end, slot = 0x4552770, 0x455293b, 0x64dfb50


def sha(data):
    return sha256(data).hexdigest()


def build(tmp, got):
    def run(*args):
        return check_output(args, cwd=tmp, text=True)

    run('rustc', '--edition=2024', '-O', '--crate-type=lib', '--emit=obj',
        str(source), '-o', 'search.o')
    run('ld', '-shared', f'-Ttext={start:#x}', f'--section-start=.got={got:#x}',
        'search.o', '-o', 'search.so')
    symbols = run('nm', '-S', 'search.so').splitlines()
    if not (f'{start:016x} {end-start:016x} T search' in symbols):
        raise AssertionError()
    relocations = run('readelf', '-Wr', 'search.o')
    fields = []
    for line in relocations.splitlines():
        if 'R_X86_64_GOTPCREL' in line:
            if not (line.split()[4:] == ['memcmp', '-', '4']):
                raise AssertionError()
            fields.append(int(line.split()[0], 16))
    if not (len(fields) == 5):
        raise AssertionError()
    linked = run('readelf', '-Wr', 'search.so')
    if not (any(line.startswith(f'{got:016x} ') and 'R_X86_64_GLOB_DAT' in line
               and 'memcmp + 0' in line for line in linked.splitlines())):
        raise AssertionError()
    bodies = []
    for name, section in [('search.o', '.text.search'), ('search.so', '.text')]:
        run('objcopy', '-O', 'binary', '-j', section, name, 'body')
        bodies.append((Path(tmp) / 'body').read_bytes())
    raw, placed = bodies
    if not (len(raw) == len(placed) == end-start):
        raise AssertionError()
    for off in fields:
        disp = int.from_bytes(placed[off:off+4], 'little', signed=True)
        if not (start + off + 4 + disp == got):
            raise AssertionError()
    return raw, placed, fields, relocations, linked


with TemporaryDirectory() as a, TemporaryDirectory() as b:
    first = build(a, slot)
    if not (first == build(b, slot)):
        raise AssertionError()
    wrong = build(b, slot+8)[1]
raw, placed, fields, relocations, linked = first
image = elf.load_image(expected=digest)
if not (image.exact_fde(start) == (start, end)):
    raise AssertionError()
if not (image.exact_fde(0x4352850) == (0x4352850, 0x4352bc9)):
    raise AssertionError()
caller = 0x4352ab6
offset = image.offset(caller)
call = image.blob[offset:offset+5]
if not (call[0] == 232 and caller+5+int.from_bytes(call[1:], 'little', signed=True) == start):
    raise AssertionError()
target = image.blob[image.offset(start):image.offset(end)]
imports = check_output(['readelf', '-Wr', 'artifacts/node/115/hl-node'], text=True)
line, = [s for s in imports.splitlines() if s.startswith(f'{slot:016x} ')]
if not ('R_X86_64_GLOB_DAT' in line and 'memcmp@GLIBC_2.2.5 + 0' in line):
    raise AssertionError()


def differences(body):
    return [i for i, (u, v) in enumerate(zip(body, target, strict=True)) if u != v]


if not (placed == target):
    raise AssertionError()
if not (differences(wrong) == fields):
    raise AssertionError()
if not (differences(bytes([placed[0] ^ 1]) + placed[1:]) == [0]):
    raise AssertionError()
if not (set(differences(raw)) <= {off+j for off in fields for j in range(4)}):
    raise AssertionError()
record = dict(id='node115-staking-voter-search-4552770', target='node115',
              target_sha256=digest, component='staking', dependency='rust-alloc',
              label='alloc VecDeque voter key binary search at 0x4552770',
              start=start, end=end, size=len(placed), offset=0,
              source=dict(path=str((here/'placed.hex').relative_to(Path.cwd())),
                          offset=0, encoding='hex', body_sha256=sha(placed)),
              rust_source_sha256=sha(source.read_bytes()), target_body_sha256=sha(target),
              raw_equal=True, raw_differences=differences(placed), masks=[],
              object_body_sha256=sha(raw), object_differences=differences(raw),
              memcmp_slot=slot, gotpcrel_offsets=fields, caller=caller, call_hex=call.hex(),
              wrong_slot_differences=differences(wrong), builds=2)
outputs = {'placed.hex': placed.hex()+'\n', 'object.hex': raw.hex()+'\n',
           'body.json': json.dumps(record, indent=2)+'\n'}
for name, data in outputs.items():
    if sys.argv[1:] == ['--write']:
        (here/name).write_text(data)
    if not ((here/name).read_text() == data):
        raise AssertionError()
print(check_output(['rustc', '-Vv'], text=True))
print(check_output(['ld', '--version'], text=True).splitlines()[0])
print(relocations, linked, line, sep='\n')
print(outputs['body.json'])
print('raw linked match 459/459, two builds, wrong slot and opcode controls detected')
