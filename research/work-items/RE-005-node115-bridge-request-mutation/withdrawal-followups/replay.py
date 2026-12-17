"""RE-005 #3917. Follow normal edges only, never execute the target."""
import contextlib
import hashlib
import io
from pathlib import Path
import runpy
import struct
import subprocess

base = Path(__file__).resolve().parent.parent
for name in ['src/state.rs','src/raw_signature_tracker.rs','tests/withdrawal_followups.rs','Cargo.lock']:
    path = Path('src/bridge') / name
    print(hashlib.sha256(path.read_bytes()).hexdigest(),path)
for tool in ['rustc','cargo']:
    print(subprocess.check_output([tool,'+1.95.0','-V'],text=True).strip())
for sibling in ['withdrawal-payload','finished-withdrawal-flat','withdrawal-return']:
    with contextlib.redirect_stdout(io.StringIO()) as log:
        data = runpy.run_path(str(base / sibling / 'replay.py'))
    lines = log.getvalue().splitlines()
    print(sibling, lines[-1])
    if sibling == 'withdrawal-return':
        print(*[x.rstrip() for x in lines if not x.startswith('0x3f0')],sep='\n')
code, image, decoder, records = (data[k] for k in ('code','image','decoder','records'))
records('-WS','.rodata           PROGBITS        0000000000430400 430400',
        '.data.rel.ro      PROGBITS        00000000063f3c20 63f1c20')
for va,loc,line,col in [(0x44d7e3b,0x648c3d0,177,40),(0x44d7e88,0x648c3e8,178,45)]:
    i = code[va]
    assert i.mnemonic=='lea' and i.op_str.startswith('r8, [rip') and va+i.size+i.disp==loc
    records('-Wr',f'{loc:016x}  0000000000000008 R_X86_64_RELATIVE                         43e33a')
    raw = image[loc-8192:loc-8192+24]
    path = image[0x43e33a:0x43e33a+17]
    print(hex(loc),raw.hex(),path.hex(),path,line,col)
    def valid(buf):
        return struct.unpack('<QQII',buf)==(0,len(path),line,col) and path==b'l1/src/bridge2.rs'
    assert valid(raw)
    for n in range(24):
        changed = bytearray(raw)
        changed[n] ^= 1
        assert not valid(changed)

# The first branch sees the helper's dword. The other branches see the
# individual qword tags. Follow disassembled successors for every combination.
def walk(ins, present, a, b):
    pc = 0x44d7dfa
    outcomes = {0x44d7dff:('jne',not present),0x44d7e5f:('je',not a),0x44d7eb2:('je',not b)}
    calls = []
    writes = []
    for _ in range(80):
        if pc == 0x44d7d95:
            return calls,writes
        i = ins[pc]
        pc += i.size
        if i.mnemonic=='call':
            calls.append(i.operands[0].imm)
        elif i.mnemonic=='jmp':
            pc = i.operands[0].imm
        elif i.mnemonic.startswith('j'):
            kind,taken = outcomes[i.address]
            assert i.mnemonic == kind
            if taken:
                pc = i.operands[0].imm
        elif i.op_str.startswith(('byte ptr [rbx','word ptr [rbx','xmmword ptr [rbx')):
            writes.append(i.address)
    raise AssertionError('unexpected path')

def check(ins, show=False):
    for bits in range(8):
        present,a,b = bits&4,bits&2,bits&1
        calls,writes = walk(ins,present,a,b)
        expected = [0x3689fd0]+[0x3935fe0]*bool(a)+[0x36898b0]+[0x3935fe0]*bool(b)+[0x3ce0ac0]
        assert calls == (expected if present else [])
        assert writes == ([0x44d7eeb,0x44d7eef,0x44d7ef3,0x44d7efd] if present else [0x44d7ef9,0x44d7efd])
        if show:
            print(bits, 'calls', *map(hex,calls),'output stores',*map(hex,writes))
check(code,True)
for va in [0x44d7dff,0x44d7e54,0x44d7e5f,0x44d7e66,0x44d7ea4,0x44d7eb2,0x44d7ebc,
           0x44d7edd,0x44d7ef7,0x44d7f02]:
    raw = bytearray(code[va].bytes)
    raw[-1] ^= 1
    try:
        check({**code,va:next(decoder.disasm(raw,va))})
    except (AssertionError,KeyError):
        print('rejected edge edit',hex(va))
    else:
        raise AssertionError(hex(va))
print('48 location edits rejected')
for profile in [[],['--release']]:
    log = subprocess.check_output(['cargo','+1.95.0','test','--offline','--locked',
        '--manifest-path','src/bridge/Cargo.toml',*profile,'--','--test-threads=1','--nocapture'],text=True)
    print(profile)
    assert log.count('follow ')==9
    for line in log.splitlines():
        if 'follow ' in line:
            print('follow '+line.split('follow ')[1])
        if 'test result:' in line:
            print(line.split('; finished')[0])
