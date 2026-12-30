"""Offline frame comparison. Run at repository root with Python 3.12."""
import contextlib
import io
from pathlib import Path
import runpy
import subprocess

packet = Path(__file__).parent
line = packet.parent/'collector-line'
with contextlib.redirect_stdout(io.StringIO()) as previous:
    ctx = runpy.run_path(str(line/'check.py'))
assert previous.getvalue() == (line/'offline.log').read_text(encoding="utf-8")
ops, data, literal, digits, run, node, md, sha = (
    ctx[k] for k in ('ops','data','literal','table','run','node','md','sha'))
print('RE-001 #3906 Linux x86-64 node #115', sha(data))
print(run('rustc','--version').strip())
print(run('python3','-B',packet.parents[1]/'RE-009-node115-render-checkpoint-clock/verify.py').strip())
pending = {0x57a6f10,0x50ed0f0,0x1628bc0,0x162a760,0x1680500,0x50a3510}
with subprocess.Popen(['readelf','-wf',node],stdout=subprocess.PIPE,text=True) as proc:
    for row in proc.stdout:
        if ' FDE ' not in row:
            continue
        a,b = [int(x,16) for x in row.split('pc=')[1].split('..')]
        if a not in pending:
            continue
        pending.remove(a)
        raw = data[a-4096:b-4096]
        print(row.strip(),sha(raw))
        if a in (0x57a6f10,0x50ed0f0):
            for op in md.disasm(raw,a):
                ops[op.address] = op
                print(hex(op.address),op.bytes.hex(),(op.mnemonic+' '+op.op_str).rstrip())
            assert op.address+op.size == b
    assert proc.wait()==0 and not pending

edges = {0x50e8a35:0x4fcd860,0x4fcd8b0:0x57a6f10,0x4fcd8bc:0x649ffd0,
         0x4fcd8c3:0x43b857,0x4fcd8d2:0x64df6f0,0x57a6f23:0x64e1158,
         0x57a6f5b:0x64e1160,0x50ed189:0x50a3510}
for pc,dest in edges.items():
    op = ops[pc]
    print(hex(pc),op.bytes.hex(),op.mnemonic,op.op_str,hex(dest))
    def resolve(buf):
        return pc+len(buf)+int.from_bytes(buf[-4:],'little',signed=True)
    assert resolve(op.bytes)==dest
    bad = op.bytes.copy()
    bad[-4] ^= 1
    assert resolve(bad)!=dest
assert data[0x43b857:0x43b859] == bytes.fromhex('c000')
assert ops[0x57a6f39].bytes.hex()=='ff5020'
slots = {0x64df6f0:0x1680500,0x64e1158:0x1628bc0,0x64e1160:0x162a760,
         0x649ffd0+0x20:0x50ed0f0,0x649ffd0+0x18:0x50b5fc0}
for row in run('readelf','-rW',node).splitlines():
    if row.startswith('000000000'):
        slot=int(row.split()[0],16)
        if slot in slots:
            print(row)
            assert row.split()[2:]==['R_X86_64_RELATIVE',f'{slots.pop(slot):x}']
assert not slots

separator = bytes(ops[0x57a6f34].bytes[1:2])
assert separator == b'T'
dates = [b'2026-01-02',b'2000-02-29',b'2016-12-31',b'-0001-01-01']
times = [b'00:00:00',b'12:34:56.123',b'23:59:60.000001',b'00:00:01.000000001']
values = b'-0.0 1.0 0.00001 1e-6 1e+16 5e-324 1.7976931348623157e+308 0.0 0.0 0.0 0.25'.split()

def frame(n,i,sep):
    time = literal(0x4fcd889)+dates[i]+sep+times[i]+literal(0x4fcd8ec)
    pairs = []
    for x in range(n):
        key = bytes([digits[x//16],digits[x%16]])*20
        pairs.append(literal(0x5058168)+literal(0x4e1c27a)+literal(0x2eabb62,2)+key+
                     literal(0x4e1c29d)+literal(0x50581bc)+values[x%len(values)]+literal(0x5058207))
    return (literal(0x50e8a10)+time+literal(0x50e8a5f)+literal(0x5058060)+
            literal(0x505828c).join(pairs)+literal(0x505842b)+literal(0x50e8bbc)+literal(0x50e8c06))

cmd = ['cargo','test','--offline','--locked','--manifest-path',
       str(ctx['shared']['SRC'].with_name('Cargo.toml')),'--test','json','projected_frames','--','--nocapture']
print(*cmd)
frames = [l[6:] for l in subprocess.check_output(cmd).splitlines(True) if l.startswith(b'frame ')]
assert len(frames)==16
for j,actual in enumerate(frames):
    n,i = [0,1,64,65][j//4],j%4
    assert actual == frame(n,i,separator)
    assert actual != frame(n,i,b' ')
    print(n,len(actual),sha(actual),actual[:40])
print('equal bytes',sum(map(len,frames)),'wrong separators rejected',len(frames),
      'wrong edges rejected',len(edges))
