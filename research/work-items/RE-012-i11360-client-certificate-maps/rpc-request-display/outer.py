"""RE-012. Static #115 error construction and nested format dispatch."""
import sys
from pathlib import Path
import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'rpc-frame-slice'))
from slice import X, N, require

BOX, BUILD, CAPTURE = 0x4ece230, 0x4ece2a0, 0x5c8afb0
WRITE, DISPLAY, DYN, AS_REF, THUNK, STRING, PAD = (
    0x1680500, 0x1457050, 0x1456ae0, 0x4ecdc50, 0x1455e50, 0x581fe80, 0x167fa70)
DROP, VT, DESC = 0x4ecddc0, 0x649e478, 0x44045c
FUNCS = {BOX, BUILD, CAPTURE, WRITE, DISPLAY, DYN, AS_REF, THUNK, STRING, PAD, DROP}
SLOTS = {VT:DROP, VT+8:AS_REF, 0x649ddf8:STRING, 0x64dfc28:DISPLAY,
         0x64e00b8:CAPTURE, 0x64df6f0:WRITE, 0x64df720:PAD,
         0x64df480:N.ALLOC, 0x64df4a0:N.FREE}
TABLE, SINK = N.CONFIG, 0xf0001234


def setup(image):
    n = N.Native(image)
    m = n.m
    rel = image.relative()
    for slot, target in SLOTS.items():
        require(rel[slot] == target, (hex(slot),hex(rel[slot]),hex(target)))
        m.memory.statics[slot] = target
    m.memory.statics[0x6500059] = 1  # modeled cached backtrace setting
    m.real |= FUNCS
    return n


def case(image, data, spare, fail=0, corrupt=False):
    n = setup(image)
    m = n.m
    mem = m.memory
    buf = n.take(len(data)+spare) if data else 1
    if data:
        mem.put_bytes(buf,data+b'!'*spare)
    triple = (len(data)+spare,buf,len(data))
    for j,value in enumerate(triple):
        mem.write(N.VALUE+8*j,8,value)
    box = m.run(BOX,{X.RDI:N.VALUE})
    require(n.live[box] == 80 and mem.read(box,8) == VT, 'box')
    require(mem.read(box+8,8) == 1, 'disabled trace')
    require(tuple(mem.read(box+i,8) for i in (56,64,72)) == triple, 'moved string')
    mem.write(N.REF,8,box)
    mem.write(N.OUT,8,N.REF)
    mem.write(N.OUT+8,8,mem.read(0x64dfc28,8))
    mem.write(TABLE+24,8,SINK)
    parts = []

    def record(machine):
        r = machine.regs
        require(r[X.RDI] == N.SRC, 'sink')
        parts.append(mem.bytes_at(r[X.RSI],r[X.RDX]) if r[X.RDX] else b"")
        r[X.RAX] = int(len(parts)==fail)

    m.slots[SINK] = record
    result = m.run(WRITE,{X.RDI:N.SRC,X.RSI:TABLE,X.RDX:DESC,X.RCX:N.OUT})
    require(result & 255 == int(bool(fail)), 'status')
    require(parts == [b'request err: ',data][:(fail or 2)],parts)
    if corrupt:
        mem.write(box+56,8,len(data))
    m.run(mem.read(mem.read(box,8),8),{X.RDI:box})
    require(not n.live and n.frees == ([triple[0]] if data else [])+[80],n.frees)
    return m.seen, parts, n.frees


def native(image, entries, seen):
    for a,b,h in N.fde_rows(image,entries):
        print(hex(a),hex(b),h,file=sys.stderr)
    cs = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    for pc in sorted(seen):
        a = image.offset(pc)
        op = next(cs.disasm(image.blob[a:a+15],pc,count=1))
        print(hex(pc),op.bytes.hex(),op.mnemonic,op.op_str or '-',file=sys.stderr)


def main():
    image = X.load_image()
    seen = set()
    for a,b in SLOTS.items():
        print(hex(a),hex(b),file=sys.stderr)
    rows = (HERE.parent/'rpc-integer-display/vectors.tsv').read_bytes().splitlines()[1:]
    messages = [line.split(b'\t')[2] for line in rows if line.startswith((b'2\t12\t',b'3\t12\t'))]
    require(len(messages)==2, 'B2')
    for data in messages+[b'']:
        for spare in ([0,17] if data else [0]):
            for fail in (0,1,2):
                path,parts,frees = case(image,data,spare,fail)
                seen.update(path)
                print('spare',spare,'fail',fail,'frees',frees,'attempted',parts)
            if spare:
                try:
                    case(image,data,spare,corrupt=True)
                except X.Halt as e:
                    require(str(e)=='release of an unknown owner or size', str(e))
                    print('capacity replaced by length:',e)
                else:
                    raise AssertionError('accepted wrong capacity')
    require(FUNCS <= seen, FUNCS-seen)
    native(image,FUNCS,seen)


if __name__ == '__main__':
    main()
