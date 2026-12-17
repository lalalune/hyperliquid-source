"""Replay from repo root. Only authored Rust tests are executed."""
import codecs
from pathlib import Path
import runpy
import subprocess

shared = runpy.run_path(str(Path(__file__).resolve().parents[1]/'collector-last-row/check.py'))
run, sha, node, md = (shared[k] for k in ('run','digest','NODE','MD'))
shared['target'](0x4e3dfb0,0x4e3e226,[0x5a71e10])
data = node.read_bytes()
assert sha(data) == shared['SHA']
ro = next(l for l in run('readelf','-SW',node).splitlines() if ' .rodata ' in l)
print(ro)
assert ro.split()[3:5] == ['0000000000430400','430400']
table = data[0x455d40:0x455d50]
assert table == b'0123456789abcdef'
print('0x455d40',table)
ranges = {0x4e3dfb0:0x4e3e226,0x50e89d0:0x50e8cf3,0x5057fe0:0x5058501,
          0x4e1c250:0x4e1c354,0x56187a0:0x5618886,0x2eabb50:0x2eabcde,
          0x4d55b50:0x4d55cb2,0x1629690:0x1629795,0x1546570:0x15466f3,
          0x4fcd860:0x4fcd99c}
ops = {}
with subprocess.Popen(['readelf','-wf',node],stdout=subprocess.PIPE,text=True) as proc:
    for line in proc.stdout:
        if ' FDE ' not in line:
            continue
        a,b = [int(x,16) for x in line.split('pc=')[1].split('..')]
        if a not in ranges:
            continue
        assert ranges.pop(a)==b
        raw = data[a-4096:b-4096]
        print(line.strip(),sha(raw))
        for op in md.disasm(raw,a):
            ops[op.address]=op
            if a != 0x4e3dfb0:
                print(hex(op.address),op.bytes.hex(),(op.mnemonic+' '+op.op_str).rstrip())
        assert op.address+op.size==b
    assert proc.wait()==0 and not ranges

slots = {0x64e0990:0x1629690,0x64e0f80:0x1546570,0x64e0020:0x14c3b30,
         0x64e0f88:0x64ffe50,0x64e4d08:0x2eabb50,0x64e13d0:0x5d0e4c0}
for line in run('readelf','-rW',node).splitlines():
    if line.startswith('000000000'):
        slot=int(line.split()[0],16)
        if slot in slots:
            print(line)
            assert line.split()[2:]==['R_X86_64_RELATIVE',f'{slots.pop(slot):x}']
assert not slots
edges = {0x4e3dfca:0x64e0990,0x4e3e01a:0x64e0f80,0x4e3e0a4:0x64e0020,
         0x4e3e121:0x50e89d0,0x4e3e144:0x64e0f88,0x4e3e15a:0x14c3950,
         0x4e3e162:0x1533e80,0x4e3e176:0x14c4d00,0x50e8a35:0x4fcd860,
         0x50e8b2a:0x5057fe0,0x50e8c1c:0x14c37f0,0x505819a:0x4e1c250,
         0x50582dc:0x4e1c250,0x50581cd:0x56187a0,0x5058310:0x56187a0,
         0x4e1c260:0x64e4d08,0x2eabb89:0x455d40,0x56187fe:0x64e13d0,
         0x4d55bb8:0x5b2e730,0x4d55bf6:0x5168480,0x4d55c29:0x5806a40}
for pc,dest in edges.items():
    op=ops[pc]
    assert op.mnemonic == {0x4e3e144:'mov',0x2eabb89:'lea'}.get(pc,'call')
    def resolve(raw):
        return pc+len(raw)+int.from_bytes(raw[-4:],'little',signed=True)
    assert resolve(op.bytes)==dest
    bad=op.bytes.copy()
    bad[-4]^=1
    assert resolve(bad)!=dest
print('verified edges and rejected corrupt displacements',len(edges))


def literal(pc,n=1):
    op=ops[pc]
    assert op.mnemonic=='mov' and 'ptr [' in op.op_str
    return bytes(op.bytes[-n:])


def frame(digits):
    pairs=[]
    for x in range(256):
        key=(digits[x//16:x//16+1]+digits[x%16:x%16+1])*20
        pairs.append(literal(0x5058168)+literal(0x4e1c27a)+literal(0x2eabb62,2)+key+
                     literal(0x4e1c29d)+literal(0x50581bc)+b'1'+literal(0x5058207))
    return (literal(0x50e8a10)+b'"T"'+literal(0x50e8a5f)+literal(0x5058060)+
            literal(0x505828c).join(pairs)+literal(0x505842b)+literal(0x50e8bbc)+literal(0x50e8c06))


assert ops[0x4d55bcc].op_str=='rdx, 0x40' and ops[0x4d55bd0].mnemonic=='jbe'
assert literal(0x56187e7,4)==b'null'
assert ops[0x505818a].op_str=='esi, 0x2a' and ops[0x505818f].op_str=='ecx, 0x14'
cmd=['cargo','test','--locked','--offline','--manifest-path',shared['SRC'].with_name('Cargo.toml'),
     '--test','line','post_filter','--','--nocapture']
print(*cmd)
fixture,=[line[8:] for line in run(*cmd).splitlines() if line.startswith('fixture ')]
actual=codecs.decode(fixture,'unicode_escape').encode('ascii')
assert actual==frame(table)
print('256-key frame',len(actual),sha(actual),actual[:63],actual[-55:])
for i in range(16):
    bad=bytearray(table)
    bad[i]^=1
    assert frame(bytes(bad))!=actual
print('16 corrupted hex digits rejected')
