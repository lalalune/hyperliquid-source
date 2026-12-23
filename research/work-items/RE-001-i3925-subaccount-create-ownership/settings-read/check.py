"""MIT. Interpret one complete #115 lookup FDE with a synthetic map."""
import hashlib
import struct
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from verify import x, SHA, check

tmp = Path(sys.argv[1])
image = x.load_image(expected=SHA)
print(SHA, sys.version.split()[0])
start, end = image.exact_fde(0x3c18260)
check(end == 0x3c18389 and image.relative()[0x64e6a50] == start, 'binding')
print(hex(start), hex(end), 'map', *map(hex,image.exact_fde(0x4716f00)))
code = x.decode_range(image,start,end)
source = (tmp/'body').read_bytes()
target = b''.join(i.data for i in code)
for name, body in [('target',target),('source',source)]:
    print(name,len(body),hashlib.sha256(body).hexdigest())
check((len(target),len(source)) == (297,288),'extent mismatch')
relocs = subprocess.check_output(["objdump","-r","-j",".text.settings",tmp/"l1.o"],text=True)
symbols = subprocess.check_output(["nm","-S",tmp/"l1.o"],text=True)
for i,offset in enumerate([24,64,72]):
    symbol = f".LCPI0_{i}"
    check(f"{16*i:016x} r {symbol}" in symbols,"pool symbol")
    check(any(line.split()==[f"{offset:016x}","R_X86_64_PC32",symbol+"-0x0000000000000004"]
              for line in relocs.splitlines()),"pool relocation")
data = (tmp/'data').read_bytes()
check(len(data)==48,'pool')
for n,(pc,va) in enumerate([(0x3c18274,0x453b70),(0x3c18298,0x455bb0),(0x3c182a0,0x4543c0)]):
    off = image.offset(pc)
    check(pc+8+struct.unpack_from('<i',image.blob,off+4)[0] == va,'xref')
    at = image.offset(va)
    raw = image.blob[at:at+16]
    check(raw==data[n*16:n*16+16],'compiled constant')
    print(hex(pc),hex(va),raw.hex())

state, key, out, row = [x.HEAP_BASE+512*i for i in range(1,5)]
vm = x.Machine(image)


def replay(rig, case):
    m = rig.memory
    calls = []
    def find(cpu):
        check(cpu.regs[x.RDI]==state+176 and cpu.regs[x.RSI]==key,'lookup ABI')
        calls.append(1)
        cpu.regs[x.RAX] = 0 if case[20]==2 else row

    rig.calls = {0x4716f00:find}
    m.put_bytes(key,case[:20])
    m.put_bytes(state+104,struct.pack('<4d',2,3,4,5))
    m.put_bytes(row,struct.pack('<Q13d',256+case[20],*range(6,19))+
                case[21:]+b'\xbc'*4+struct.pack('<d',19))
    m.put_bytes(out-8,b'\xcd'*136)
    check(rig.run(start,{x.RDI:out,x.RSI:state,x.RDX:key}) == out,'sret')
    raw = m.bytes_at(out,120)
    check(m.bytes_at(out-8,8)==m.bytes_at(out+120,8)==b'\xcd'*8,'guards')
    check(raw[108:112]==b'\xcd'*4,'padding')
    active = any(raw[104:108])
    if not active:
        fill = 0xa5 if calls and case[20] in (1,255) else 0xcd
        check(raw[40:104]==bytes([fill])*64,'inactive bytes')
    logical = bytes([len(calls)])+raw[:40]+(raw[40:104] if active else bytes(64))+raw[104:108]+raw[112:]
    return logical,raw


def cases():
    for b in (255,254):
        keybytes = bytes([b])*20
        yield keybytes+b'\x01'*5
        for i in range(20):
            for v in range(256):
                if v!=b:
                    yield keybytes[:i]+bytes([v])+keybytes[i+1:]+b'\x01'*5
    for enabled in (0,1,2,255):
        for kind in (0,1,256,0xffffffff):
            yield bytes(range(20))+struct.pack('<BI',enabled,kind)


inputs = list(cases())
oracle = subprocess.check_output([tmp/'d1'],input=b''.join(inputs))
check(len(oracle)==117*len(inputs),'driver')
digest = hashlib.sha256()
for i,case in enumerate(inputs):
    result,raw = replay(vm,case)
    check(result==oracle[117*i:117*(i+1)],('case',i,result.hex()))
    digest.update(case+raw+result)
    if i in (0,1,5101,5102) or i>=10202:
        print(i,case.hex(),raw.hex(),result.hex())
check(vm.seen=={i.va for i in code},'coverage')
print('cases',len(inputs),'instructions',len(vm.seen),'transcript',digest.hexdigest())
for i,va,old,new in [(0,0x3c18289,255,254),(5101,0x3c182b1,255,254),
                     (10203,0x3c182d0,0,1),(10207,0x3c18357,120,112)]:
    check(image.blob[image.offset(va)]==old,'anchor')
    observed,_ = replay(x.Machine(image,{va:new}),inputs[i])
    check(observed!=oracle[117*i:117*(i+1)],'mutation')
    print('rejected',i,hex(va),old,new)
