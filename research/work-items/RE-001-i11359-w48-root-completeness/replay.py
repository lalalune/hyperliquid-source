"""Offline replay from repository root. Captured ELF is only read as data."""
import hashlib, json, platform, runpy, struct, subprocess, sys
from pathlib import Path
if not (__debug__):
    raise AssertionError('Python optimization disables evidence assertions')
P = Path(__file__).resolve().parent
ROOT = Path.cwd()
pins = json.loads((P/'inputs.json').read_text())
for name, digest in pins['sha256'].items():
    if not (hashlib.sha256(Path(name).read_bytes()).hexdigest() == digest):
        raise AssertionError(name)
W = ROOT / 'work/w48/replay'
W.mkdir(parents=True, exist_ok=True)
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
if not (hashlib.sha256(Path('artifacts/node/115/hl-node').read_bytes()).hexdigest() == TARGET):
    raise AssertionError()
checks = ['RE-009-node115-checkpoint-to-root-slots', 'RE-009-node115-top-level-root-capture']
for packet in checks:
    subprocess.run([sys.executable, '-B', f'research/work-items/{packet}/verify.py'], check=True)
refpath = P.parent / 'RE-009-node115-hash-signature-tracker-root/reference.py'
if not (hashlib.sha256(refpath.read_bytes()).hexdigest() == 'a506be29cff87c47c46eb315dcb0b14bd8610af6aa59872c15b089674e147be6'):
    raise AssertionError()
ref = runpy.run_path(str(refpath)); ref['self_test']()
subprocess.run(['cargo', 'build', '--locked', '--offline', '-j', '2', '--manifest-path',
    'src/node115-abci/Cargo.toml', '--target-dir', str(W)], check=True)
subprocess.run(['rustc', '--edition=2024', '-Dwarnings', str(P/'probe.rs'), '-L',
    f'dependency={W}/debug/deps', '--extern', f'node115_abci={W}/debug/libnode115_abci.rlib',
    '-o', str(W/'probe')], check=True)
records = json.loads((P.parent/'RE-009-node115-checkpoint-to-root-slots/records.json').read_text())
fields = ['locus'] + [r['key'] for r in records if r['scope']=='exchange' and r['index']>0]
if not (len(fields)==59):
    raise AssertionError()
known = [12,13,15,17,23,24,25,26,27,38,46,50,55]
missing = [i for i in range(59) if i not in known]
hash_bytes, encode = ref['blake3'], ref['encode']
leaf = lambda b: ('leaf', hash_bytes(b))
q = lambda v: struct.pack('<Q', v)
quantity = lambda b: ('nested', [(0,leaf(b)),(1,leaf(b''))])
cases = []
for present in (False, True):
    b = bytearray([0xcc])*0x42c8
    values = {0x28:41, 0x4220:0x8000000000000000,0x4228:0x1020304050607080,
        0x4230:2**64-1,0x4238:0x3fc0000000000000,0x4240:0,0x4248:2**64-1,
        0x4270:37,0x10f0:0,0x1100:7}
    for offset,value in values.items(): b[offset:offset+8]=q(value)
    b[0x10e8:0x10ec]=struct.pack('<I',present)
    b[0x10f8:0x10fc]=struct.pack('<I',present)
    b[0x4288:0x4294]=struct.pack('<iII',(1970<<13)|(1<<4),0,0)
    b[0x42ac:0x42b0]=bytes([0,1,1,0])
    freeze = ([(0,leaf(q(0)))] if present else [])+[(1,leaf(q(present)))]
    account = ([(0,quantity(q(7)))] if present else [])+[(1,leaf(q(present)))]
    rows = [(12,leaf(q(values[0x4220]))),(13,('nested',freeze)),(15,leaf(bytes(12))),
        (17,leaf(q(values[0x4228]))),(23,leaf(b'\0')),(24,leaf(q(2**64-1))),
        (25,leaf(q(values[0x4238]))),(26,('nested',account)),
        (27,('nested',[(0,quantity(q(0))),(1,quantity(q(2**64-1)))])),
        (38,leaf(b'\1')),(46,leaf(b'\1')),(50,leaf(b'\0')),(55,leaf(q(37)))]
    expected = encode(('nested',rows))
    lines = subprocess.check_output([str(W/'probe')],input=b).decode().splitlines()
    if not (lines[0]==','.join(f'{i}:{fields[i]}' for i in missing)):
        raise AssertionError()
    if not (lines[1]==expected.hex()):
        raise AssertionError()
    if not (lines[2]==hash_bytes(expected).hex()):
        raise AssertionError()
    if not (lines[3].split(',')==fields):
        raise AssertionError()
    # Two independent corruption controls: dense reindexing and nil-as-empty.
    dense=encode(('nested',list(enumerate([v for _,v in rows]))))
    if not (hash_bytes(dense).hex()!=lines[2]):
        raise AssertionError()
    if not (hash_bytes(b'\xc0').hex()!=hash_bytes(b'\x90').hex()):
        raise AssertionError()
    cases.append({'present':present,'input_sha256':hashlib.sha256(b).hexdigest(),
        'synthetic_completion_preimage_sha256':hashlib.sha256(expected).hexdigest(),
        'synthetic_completion_root':lines[2], 'bytes':len(expected)})
versions={t:subprocess.check_output([t,'--version'],text=True).splitlines()[0] for t in ['rustc','cargo','objdump']}
result={'target_sha256':TARGET,'platform':platform.system()+' '+platform.machine(),
 'versions':versions,'python':platform.python_version(),'known_slots':known,
 'missing_slots':[{'index':i,'field':fields[i]} for i in missing],
 'single_missing_controls':59,'all_missing_count':59,'cases':cases,
 'root_claim':'synthetic completion only; real incomplete capture returns no root'}
saved = json.loads((P/'measurements.json').read_text())
for key in ['target_sha256','known_slots','missing_slots','single_missing_controls','all_missing_count','cases','root_claim']:
    if not (result[key] == saved[key]):
        raise AssertionError(key)
(W/'measurements.json').write_text(json.dumps(result,indent=2)+'\n')
print(json.dumps(result,indent=2))
