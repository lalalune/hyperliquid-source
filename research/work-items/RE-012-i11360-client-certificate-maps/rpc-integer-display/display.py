"""Interpret the #115 tag-3 Debug path with a recording write_str sink."""
import sys
from pathlib import Path
import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'rpc-frame-slice'))
from slice import X, N, require

DEBUG, FIELD, DIRECT, INDIRECT = 0x16087a0, 0x167d950, 0x1609a40, 0x1609930
FMT, TABLE, SINK = N.CONFIG, N.CONFIG+64, 0xf0001234


def main():
    image = X.load_image()
    m = N.Native(image).m
    mem = m.memory
    rel = image.relative()
    for slot, target in [(0x64dfad0,FIELD),(0x6403200,DIRECT),(0x6403220,INDIRECT),
                         (0x64e1940,0x1609a70)]:
        require(rel[slot] == target,hex(slot))
        mem.statics[slot] = target
    for j in range(13):
        slot = 0x6403308+8*j
        mem.statics[slot] = rel[slot]
        print(hex(slot),hex(rel[slot]),mem.read(0x46aa30+8*j,8),file=sys.stderr)
    m.real |= {FIELD,DIRECT,INDIRECT}
    mem.write(N.REF,8,N.VALUE)
    mem.write(FMT,8,N.OUT)
    mem.write(FMT+8,8,TABLE)
    mem.write(FMT+16,8,0x60000020)
    mem.write(TABLE+24,8,SINK)

    def dispatch(machine):
        r = machine.regs
        require((r[X.RDI],r[X.RSI]) == (N.OUT,TABLE), 'output')
        require(mem.bytes_at(r[X.RDX],2) == b'\xc0\0', 'default argument')
        pair = r[X.RCX]
        require(mem.read(mem.read(pair,8),8) == N.VALUE, 'error reference')
        require(mem.read(pair+8,8) == DEBUG, 'debug target')
        r[X.RAX] = 0

    require(rel[0x64df6f0] == 0x1680500, 'dispatch')
    m.slots[0x1680500] = dispatch
    m.run(0x1609a70,{X.RDI:N.VALUE,X.RSI:FMT})

    def write(machine):
        r = machine.regs
        require(r[X.RDI] == N.OUT, 'sink')
        parts.append(mem.bytes_at(r[X.RSI],r[X.RDX]))
        r[X.RAX] = int(len(parts) == fail)

    m.slots[SINK] = write

    def run(e,f,stop=0):
        nonlocal fail
        fail = stop
        parts.clear()
        mem.put_bytes(N.VALUE,bytes([3,e,f]))
        m.run(DEBUG,{X.RDI:N.REF,X.RSI:FMT})
        require(m.regs[X.RAX]&255 == int(bool(stop)), 'status')
        require(len(parts) == (stop or 10),parts)
        return b''.join(parts).decode()

    parts,fail = [],0
    prefix = mem.bytes_at(0x444d6d,25)
    require(prefix == b'\x16TcpRead::bincode err: \xc0\0',prefix)
    print('expected\tfound\tmessage')
    for e in range(13):
        for f in range(13):
            print(e,f,prefix[1:-2].decode()+run(e,f),sep='\t')
    for e in (2,3):
        for stop in range(1,11):
            run(e,12,stop)
        print('sink failures',e,12,'1..10',file=sys.stderr)
    slot = 0x6403308+12*8
    mem.statics[slot] = rel[slot]+1
    require(run(3,12).endswith('eserved@ }'),'pointer control')
    print('pointer +1',repr(parts[-2]),file=sys.stderr)
    cs = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    for a,b,h in N.fde_rows(image,{DEBUG,FIELD,DIRECT,INDIRECT,0x1609a70}):
        print(hex(a),hex(b),h,file=sys.stderr)
        for pc in sorted(m.seen):
            if a <= pc < b:
                off = image.offset(pc)
                op = next(cs.disasm(image.blob[off:off+15],pc,count=1))
                print(hex(pc),op.bytes.hex(),op.mnemonic,op.op_str or '-',file=sys.stderr)


if __name__ == '__main__':
    main()
