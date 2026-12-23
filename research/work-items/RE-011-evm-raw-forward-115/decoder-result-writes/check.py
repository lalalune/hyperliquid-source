"""Static Linux #115 result stores vs independently rebuilt Rust."""
from pathlib import Path
from hashlib import sha256
from subprocess import check_output
from struct import pack
import csv
import tempfile

here = Path(__file__).resolve().parent
node = 'artifacts/node/115/hl-node'
src = Path('src/node115-raw-hex-decoder/src')
image = Path(node).read_bytes()
digest = sha256(image).hexdigest()
assert digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('RE-011 #115', digest)
for cmd in ('rustc', 'objdump', 'python3'):
    print(check_output([cmd, '--version'], text=True).splitlines()[0])
frames = check_output(['readelf', '-wf', node], text=True)
for row in csv.DictReader((here.parent / 'functions.tsv').open(), delimiter='\t'):
    if row['role'] not in ('hex_first_invalid', 'hex_decode', 'string_bytes_adapter'):
        continue
    start, stop, off = [int(row[k], 16) for k in ('start_va', 'end_va_exclusive', 'file_offset')]
    frame, = [l for l in frames.splitlines() if f'pc={start:016x}..{stop:016x}' in l]
    body = image[off:off+stop-start]
    assert sha256(body).hexdigest() == row['sha256']
    assert sha256(body[:-1]+bytes([body[-1]^1])).hexdigest() != row['sha256']
    print(frame, row['sha256'], 'last-bit mutation rejected')
for lo, hi in [(0x167a950,0x167a98f),(0x167afe4,0x167b047),(0x167b0f3,0x167b120),
               (0x167b209,0x167b217),(0x16ef324,0x16ef34f)]:
    print(check_output(['objdump','-w','-Mintel','-d',f'--start-address={lo}',f'--stop-address={hi}',node],
                       text=True).split('>:\n',1)[1].rstrip())
table = image[0x46d50c:0x46d60c]
cases = [bytes.fromhex(r['input_hex']) for r in csv.DictReader(
    (here.parent/'hex-cases.tsv').open(), delimiter='\t')]
for i in [0,1,15,16,31,32,255,256,257]:
    cases.extend(b'0x'+b'0'*i+bytes([v])+b'0'*(257-i) for v in range(256))

def expected(data):
    if len(data)%2:
        return pack('<QI', 1<<63, 1)+b'\xa5'*12
    digits = data.removeprefix(b'0x')
    i = digits.translate(table).find(b'\xff')
    if i >= 0:
        return pack('<QIIQ', 1<<63, 0, digits[i], i)
    n = len(digits)//2
    return pack('<QQQ', n, int(n==0), n)

with tempfile.TemporaryDirectory(dir='work') as tmp:
    lib = tmp+'/libdecoder.rlib'
    for opt in ['0','3']:
        flags = ['rustc','--edition=2021','-C','opt-level='+opt]
        check_output(flags+['--crate-type=rlib','--crate-name=node115_raw_hex_decoder',
                            str(src/'lib.rs'),'-o',lib])
        check_output(flags+[str(here/'probe.rs'),'--extern','node115_raw_hex_decoder='+lib,
                            '-o',tmp+'/probe'])
        lines = check_output([tmp+'/probe'],input=''.join(d.hex()+'\n' for d in cases),
                             text=True).splitlines()
        assert len(lines)==len(cases)
        for i,(data,line) in enumerate(zip(cases,lines)):
            assert bytes.fromhex(line)==expected(data), (data,line)
            if opt=='0' and i<17:
                print(data.hex(),line)
        print('opt',opt,'slots matched',len(lines),'of',len(cases))
        assert bytes.fromhex(lines[2]) != expected(cases[2])[:12]+bytes(12)
        assert bytes.fromhex(lines[9]) != pack('<QIIQ',1<<63,0,122,2)
        print('rejected zeroed odd tail and prefix-inclusive invalid index')
