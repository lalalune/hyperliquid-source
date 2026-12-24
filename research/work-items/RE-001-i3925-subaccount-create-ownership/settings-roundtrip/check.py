"""MIT. Static child settings round trip in #115."""
import hashlib
import struct
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from verify import SHA, check, x

im = x.load_image(expected=SHA)
print(SHA, sys.version.split()[0])
vm = x.Machine(im)
entry, reader = 0x26f6360, 0x3c18260
for a in (0x285c7e0, 0x26fe590, entry, reader, 0x4716f00, 0x3ee6280):
    start, end = im.exact_fde(a)
    raw = im.blob[im.offset(start):im.offset(start)+end-start]
    print(hex(start), hex(end), hashlib.sha256(raw).hexdigest())
check(im.exact_fde(entry)[1] == 0x26f67f0, "entry extent")
check(x.decode(vm.read_code, 0x285cfab).target == entry, "caller")
state = x.HEAP_BASE+512
base, ctrl, rows = state+0x888, state+4096, state+8192
sp, key, out = x.STACK_TOP-2048, state+5000, state+5500
child = bytes.fromhex('72ae7e166d40c792e7dbbf70ea32b1e8914e802d')
actor = struct.pack('<13dIId', *range(1,14), 7, 0xabcdefff, 14)


def fixture(n, start, deleted, hit):
    token = ((start*3 % 128) << 57) + start
    return struct.pack('<4BQ', n, start, deleted, hit, token)+child+actor


def replay(cpu, case):
    n, start, deleted, hit, token = struct.unpack('<4BQ', case[:12])
    m = cpu.memory
    m.put_bytes(sp-1024, b'\xcd'*2048)
    m.put_bytes(sp+32, child)
    m.put_bytes(sp+0x1b0, actor)
    m.put_bytes(sp+0x90, bytes(120))
    m.put_bytes(key, child)
    m.put_bytes(base, struct.pack('<9Q', 40, rows, n, ctrl, 63, 56-n-deleted, n, 11, 22))
    m.put_bytes(rows-8, b'\xad'*(16+256*(n+1)))
    m.put_bytes(ctrl-512, b'\xff'*592)
    for i in range(n):
        lane = (start+i)%64
        m.write(ctrl+lane, 1, token >> 57)
        m.write(ctrl-8*(lane+1), 8, i)
        k = bytearray(child)
        if i != hit:
            k[i%20] ^= 1+i//20
        m.put_bytes(rows+256*i+224, case[4:12]+k)
    if deleted:
        m.write(ctrl+(start+n)%64, 1, 128)
    m.copy(ctrl+64, ctrl, 16)
    copies = []

    def hashed(c):
        r = c.regs
        check((r[x.RDI], r[x.RSI], m.bytes_at(r[x.RDX],20)) == (11,22,child), 'hash args')
        r[x.RAX] = token

    def copy(c):
        r = c.regs
        copies.append(r[x.RDX])
        m.copy(r[x.RDI], r[x.RSI], r[x.RDX])
        r[x.RAX] = r[x.RDI]

    cpu.calls = {0x2b6e540: hashed, 0x4717440: hashed}
    cpu.real = {0x26fe590, entry, 0x4716f00, 0x3ee6280}
    m.statics[0x64df508] = 1
    cpu.slots = {1: copy}
    cpu.regs[x.RSP], cpu.regs[x.R13] = sp, state
    pc = 0x285cc57
    for _ in range(5000):
        if pc == 0x285d01d:
            break
        cpu.seen.add(pc)
        pc = cpu.step(x.decode(cpu.read_code, pc))
    else:
        raise ValueError('missing join')
    check(copies == ([224,256] if hit == 255 else []), 'copies')
    offset = cpu.regs[x.RAX]-rows
    check(offset%256 == 0 and 0 <= offset <= n*256, 'pointer')
    check(m.bytes_at(rows-8,8) == m.bytes_at(rows+256*(n+1),8) == b'\xad'*8, 'guards')
    header = bytes([offset//256]+[m.read(base+i,8) for i in (16,40,48)])
    slots = bytes(min(255,m.read(ctrl-8*(i+1),8)) for i in range(64))
    result = header+m.bytes_at(ctrl,80)+slots+m.bytes_at(rows,256*(n+1))
    m.put_bytes(out, b'\x77'*120)
    check(cpu.run(reader,{x.RDI:out,x.RSI:base-176,x.RDX:key}) == out, 'reader')
    return result+m.bytes_at(out,120)


cases = [fixture(n,s,d,h) for n in (0,1,2,15,16,17,31)
         for s in (0,1,15,16,48,62,63) for d in (0,1)
         for h in ([255,0,n-1] if n>1 else [255,0] if n else [255])]
ref = subprocess.check_output([sys.argv[1]],input=b''.join(cases))
digest = hashlib.sha256()
at = 0
for i, case in enumerate(cases):
    size = 148+256*(1+case[0])
    expected = ref[at:at+size]+actor[:108]+b'\x77'*4+actor[112:]
    at += size
    actual = replay(vm,case)
    if actual != expected:
        print(i, [(j,a,b) for j,(a,b) in enumerate(zip(actual,expected)) if a!=b][:20])
        raise ValueError('round trip')
    if i in (0,15,len(cases)-1):
        print(i, case.hex(), actual[:148].hex(), actual[-120:].hex())
    digest.update(case+actual)
check(at == len(ref), 'Rust output size')
print('cases',len(cases),'visited',len(vm.seen),'transcript',digest.hexdigest())
for pc, old, new in [(0x26f655d,16,15),(0x26f65b7,248,240),
                     (0x26f65ce,16,12),(0x26f65e9,8,7),(0x285d01c,120,112)]:
    check(im.blob[im.offset(pc)] == old, 'mutation site')
    case = fixture(2,63,0,255)
    before = replay(vm,case)
    after = replay(x.Machine(im,{pc:new}),case)
    check(before != after, 'mutation missed')
    print('rejected',hex(pc),old,new,'first difference',next(
        i for i,(a,b) in enumerate(zip(before,after)) if a != b))
