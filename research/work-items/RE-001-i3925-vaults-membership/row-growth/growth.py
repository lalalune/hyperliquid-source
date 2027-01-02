"""Full writer differential through row allocation and retry, with synthetic allocator."""
from replay import IMAGE, CTX, USER, ROW, CTRL, ROOT, PARTS, copy, compare
import risk_position_update115 as cpu
from risk_position_update115 import RDI,RSI,RDX,RAX
import hashlib
import struct
import subprocess

NEW = ROW + 0x6000

def fixtures():
    for n in (0,1,2,3,8,17,28):
        for fail in range(1+int(n>=2)):
            for i in range(16):
                key = bytes((i*11+j*19)%256 for j in range(20))
                ledger = bytearray(320)
                struct.pack_into('<9Q',ledger,96,n,ROW,n,CTRL,63,56-n,n,123+i,789+n)
                struct.pack_into('<3Q',ledger,296,ROOT,0,1)
                rows = bytes([173])*8512
                ctrl = bytes(n)+bytes([255])*(64-n)
                table = struct.pack('<64Q',*reversed(list(range(n))+[0]*(64-n)))+ctrl+ctrl[:16]
                leaf = bytearray(232)
                leaf[8:28] = key if i%4<2 else bytes([255])*20
                leaf[230] = 1
                yield struct.pack('<BBQ',fail,i%2,2**63-1-i)+key+ledger+rows+table+leaf

def run(inputs, patches=None):
    vm = cpu.Machine(IMAGE, patches=patches)
    vm.real = {0x45927a0,0x4717440,0x3ee6740,0x4717ed0,0x3ec8320,0x3708fc0,0x3506430,0x43bd550}
    mem = vm.memory
    results = []
    for data in inputs:
        mem.reset(0xc000)
        fail, credit, units = struct.unpack_from('<BBQ',data)
        mem.put_bytes(USER,data[10:30])
        offset = 30
        for addr,size in PARTS:
            mem.put_bytes(addr,data[offset:offset+size])
            offset += size
        n = mem.read(CTX+112,8)
        sizes = []
        def alloc(m):
            if n:
                if not (m.regs[RDI] == ROW):
                    raise AssertionError()
            size = m.regs[RSI if n else RDI]
            sizes.append(size)
            if fail and len(sizes)==1:
                m.regs[RAX] = 0
            else:
                mem.put_bytes(NEW,mem.bytes_at(ROW,152*n)+bytes([173])*(8512-152*n))
                m.regs[RAX] = NEW
        vm.slots = {0x64df480:alloc,0x64df588:alloc,0x64dfb50:compare,0x64df568:copy,0x64df508:copy}
        mem.statics.update({slot:slot for slot in vm.slots})
        vm.run(0x4472ea0 if credit else 0x447db40,{RDI:CTX,RSI:USER,RDX:units})
        if not (len(sizes) in (1,2) and mem.read(CTX+104,8)==NEW):
            raise AssertionError()
        result = struct.pack('<BQQ',mem.read(CTX+312,8)!=1,sizes[0],sizes[-1] if len(sizes)>1 else 0)
        result += b''.join(mem.bytes_at(NEW if addr==ROW else addr,size) for addr,size in PARTS)
        results.append(result)
    return results, vm

if __name__ == '__main__':
    inputs = list(fixtures())
    raw,vm = run(inputs)
    print(len(raw),hashlib.sha256(b''.join(raw)).hexdigest())
    if not ({0x43bd601,0x43bd5cb,0x43bd60c,0x3ec8644,0x3ec8716,0x44730cd,0x447dd6d} <= vm.seen):
        raise AssertionError()
    expected = bytearray()
    for data,result in zip(inputs,raw):
        n = struct.unpack_from('<Q',data,30+112)[0]
        out = bytearray(result)
        for pad in (116,148):
            start = 337+152*n+pad
            out[start:start+4] = bytes([173])*4
        expected.extend(out)
    actual = subprocess.check_output(['work/vleaf/growth'],input=b''.join(inputs))
    if not (actual == expected):
        raise AssertionError(next((i,a,b) for i,(a,b) in enumerate(zip(actual,expected)) if a!=b))
    print(cpu.SHA256,len(actual),'bytes after padding mask',hashlib.sha256(actual).hexdigest())
    print('raw differences',sum(a!=b for a,b in zip(actual,b''.join(raw))))
    for va,old,new in [(0x3ec861e,1,2),(0x3ec86fb,1,2)]:
        if not (vm.read_code(va,1) == bytes([old])):
            raise AssertionError()
        sample = [d for d in inputs if not d[0] or va != 0x3ec861e]
        original,_ = run(sample)
        mutated,_ = run(sample,{va:new})
        changes = sum(a!=b for a,b in zip(original,mutated))
        if not (changes):
            raise AssertionError()
        print(hex(va),old,'->',new,changes,'changed snapshots of',len(sample))
