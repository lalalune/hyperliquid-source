"""Recover the two direct calls and the input producer's GOT caller offline."""
import re
import runpy
import struct
import subprocess
import tempfile
from pathlib import Path

if not __debug__:
    raise SystemExit("assertions required")
shared = runpy.run_path(str(Path(__file__).resolve().parents[1]/'collector-last-row/check.py'))
md, run, sha = (shared[k] for k in ('MD','run','digest'))
start = 0x5a71d90
raw = shared['target'](start, 0x5a71e1d, [])
node = shared['NODE']
data = node.read_bytes()
assert sha(data) == shared['SHA']
slot = 0x64e8718
sites = [pc for m in re.finditer(b'\xff[\x15\x25]', data[0x1418300:0x63efa00])
         if (pc := m.start()+0x1419300)+6+struct.unpack_from('<i',data,pc-4094)[0] == slot]
assert sites == [0x2e0a7f5]
rel, = [l for l in run('readelf','-rW',node).splitlines() if l.startswith('00000000064e8718 ')]
print(rel)
assert rel.split()[2:] == ['R_X86_64_RELATIVE','5a71d90']
ranges = {0x2e098e0:0x2e11140,0x4d55b50:0x4d55cb2,0x4e3dfb0:0x4e3e226,
          0x5b80ea0:0x5b810ce,0x5138730:0x5138946}
calls = {0x2e0a7f5:slot,0x4d55b90:0x5b80ea0,0x5b80ec6:0x5138730,
         0x5b80ef8:0x5138730,0x5b80fd3:0x5138730,0x5b80ee9:0x5a327a0,0x5b80fea:0x5a327a0}
with subprocess.Popen(['readelf','-wf',node], stdout=subprocess.PIPE,text=True) as proc:
    for line in proc.stdout:
        if ' FDE ' not in line:
            continue
        a,b = [int(x,16) for x in line.split('pc=')[1].split('..')]
        if a not in ranges:
            continue
        assert ranges.pop(a) == b
        print(line.strip())
        body = data[a-4096:b-4096]
        if a == 0x5138730:
            assert sha(body) == '5db9cca89e80ff8bc51e3b4a6e1d3d65bef05df707379ff8bd1245493fdee5da'
        decoded = list(md.disasm(body,a))
        assert decoded[-1].address+decoded[-1].size == b
        for op in decoded:
            pc = op.address
            if pc in calls:
                assert op.mnemonic == 'call'
                assert pc+op.size+int.from_bytes(op.bytes[-4:],'little',signed=True) == calls.pop(pc)
            if (0x2e0a7cd <= pc <= 0x2e0a7fb or a == 0x5138730 or
                    a != 0x2e098e0 and pc-a < (0x160 if a == 0x5b80ea0 else 0x50)):
                print(hex(pc),op.bytes.hex(),(op.mnemonic+' '+op.op_str).rstrip())
    assert proc.wait() == 0
assert not ranges and not calls


def compile_probe():
    src = shared['SRC']
    with tempfile.TemporaryDirectory() as tmp:
        for flags in (['--crate-type=rlib','--crate-name','projection',src,'-o','libprojection.rlib'],
                      ['--crate-type=lib','--emit=obj','-Crelocation-model=static','--extern',
                       'projection=libprojection.rlib',src.with_name('key_input.rs'),'-o','probe.o']):
            cmd = ['rustc','--edition=2021','-O',*flags]
            print(*cmd)
            subprocess.run([f.resolve() if isinstance(f,Path) else f for f in cmd],cwd=tmp,check=True)
        obj = Path(tmp)/'probe.o'
        sec, = [l.split()[1] for l in run('objdump','-h',obj).splitlines() if '.text.' in l]
        rel = run('objdump','-r','-j',sec,obj).split('file format')[-1].strip()
        print(rel)
        run('objcopy','-O','binary','-j',sec,obj,Path(tmp)/'text')
        body = (Path(tmp)/'text').read_bytes()
        print('object',len(body),sha(body),body.hex())
        return body,rel


body, rel = compile_probe()
assert (body,rel) == compile_probe()
assert len(raw) == len(body) == 141
records = [l.split() for l in rel.splitlines() if re.match('^[0-9a-f]{16} ',l)]
targets = [(0x71,'build_rows',0x4d55b50),(0x81,'consume',0x4e3dfb0)]
assert records == [[f'{i:016x}','R_X86_64_PLT32',name+'-0x0000000000000004'] for i,name,_ in targets]
linked = bytearray(body)
for i,name,dest in targets:
    assert body[i-1:i+4] == b'\xe8'+bytes(4)
    struct.pack_into('<i',linked,i,dest-(start+i+4))
    wrong = linked.copy()
    struct.pack_into('<i',wrong,i,dest+1-(start+i+4))
    assert wrong[i:i+4] != raw[i:i+4]
assert linked == raw
for i in range(len(raw)):
    corrupt = linked.copy()
    corrupt[i] ^= 1
    assert corrupt != raw
print('raw equal',sum(x==y for x,y in zip(body,raw)),'of 141, placed 141/141',sha(linked))
print('rejected 141 single-bit mutations and two wrong call targets')
