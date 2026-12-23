"""Continue from a rebased FrameReader output through the second format call."""
import sys
from pathlib import Path
import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'rpc-frame-slice'))
from slice import START, END, LIMIT, N, X, require, poll, frame

WRAP, FORMAT, STOP = 0x5ab5b50, 0x5aa9050, 0x5a6b9af
TOKEN = N.CONFIG + 64


def trace(image, cap, data, control=False):
    n = N.Native(image)
    m = n.m
    mem, r = m.memory, m.regs
    sp, owner = X.STACK_TOP-0x1000, N.BUMP-0x2000
    out = sp+0x2a0
    r[:] = [X.POISON]*16
    r[X.RSP], r[X.RBX], r[X.R12] = sp, owner, N.VALUE
    for a, v in [(out,cap),(out+8,N.SRC if cap else 1),(out+16,len(data)),
                 (owner+0xa60,LIMIT),(owner+0xa38,N.CONFIG),(owner+0xa40,0)]:
        mem.write(a,8,v)
    for off in (0xab0,0xcb0):
        mem.write(owner+off,1,0)
    mem.put_bytes(N.SRC,data)
    mem.write(N.VALUE,1,0)
    if cap:
        n.live[N.SRC] = cap
    m.real |= {WRAP,FORMAT}
    events = []

    def render(machine):
        ptr = r[X.RDX]
        require(r[X.RSI] == 0x444d6d and mem.read(ptr,8) == sp+0x7f0, 'inner args')
        require(mem.read(ptr+8,8) == 0x1609a70, 'inner formatter')
        events.append('inner')
        # No string contents consumed before the opaque conversion.
        r[X.RAX] = r[X.RDI]

    def convert(machine):
        require(r[X.RDI] == sp-0x58, hex(r[X.RDI]-sp))
        events.append('convert')
        r[X.RAX] = TOKEN

    m.slots[0x141e3a0] = render
    m.calls[0x4ece230] = convert
    pc, visited = START, set()
    for _ in range(100000):
        visited.add(pc)
        if pc == END:
            require(mem.read(out,8) == 5, 'result')
            err = n.error(out+8)
        if pc == WRAP:
            require(mem.bytes_at(r[X.RDI],32) == mem.bytes_at(out+8,32), 'error move')
        if pc == 0x5a6b936:
            require((r[X.RDI],r[X.RSI],r[X.RDX]) == (N.SRC,cap,0), 'release')
            require(mem.read(N.VALUE,1) == 0, 'early flag')
            events.append('release')
            if control:
                r[X.RSI] = len(data)
        if pc == STOP:
            break
        pc = m.step(X.decode(m.read_code,pc))
    require(pc == STOP and r[X.RSP] == sp and mem.read(N.VALUE,1) == 1, 'flag')
    require(events == ['inner','convert'] + (['release'] if cap else []), events)
    require(N.SRC not in n.live and (0x5a6b93c in visited), n.live)
    require(r[X.RDI] == out and r[X.RSI] == 0x44045c, 'outer')
    arg = r[X.RDX]
    require(mem.read(mem.read(arg,8),8) == TOKEN and mem.read(arg+8,8) == 0x1457050, 'token')
    return err, visited, n.dropped, sum(n.live.values())


def main():
    image = X.load_image()
    require(image.relative()[0x64df6e8] == 0x141e3a0, 'format slot')
    seen = set()
    print('source row length capacity error release length_control drop_hooks modeled_remaining')
    fixtures = [('empty',0,frame(b''),0,'short:1')]
    for name in ('rpc-frame-slice','rpc-lz4-length'):
        rows = (HERE.parent/name/'vectors.tsv').read_text().splitlines()[1:]
        for i,line in enumerate(rows,1):
            pair,cap,_,_,err,_ = line.split()
            if err.startswith('integer'):
                fixtures.append((name,i,bytes.fromhex(pair)[:-8],int(cap),err))
    for name,i,wire,want,expected in fixtures:
        if name == "empty":
            run = N.READER.Run(image,"rpc",dict(time_header=True,desc="frame",limit=LIMIT))
            result = run.poll([("d",wire)],False)
            require(result["result"] == ("ok",""), result)
            require([run.m.memory.read(N.READER.OUT+j,8) for j in (0,8,16)] == [0,1,0],"empty")
            cap,data = 0,b""
        else:
            cap,data,_ = poll(image,wire)
        err,path,drops,residual = trace(image,cap,data)
        require((cap,err) == (want,expected),(cap,err))
        require((drops,residual) == ((1,872) if cap else (0,0)), "drop model")
        seen.update(path)
        control = '-'
        if cap != len(data):
            try:
                trace(image,cap,data,True)
            except X.Halt as exc:
                require(str(exc) == 'release of an unknown owner or size',str(exc))
                control = 'size-rejected'
            else:
                raise AssertionError('missed size')
        print(name,i,len(data),cap,err,int(0x5a6b936 in path),control,drops,residual)
    for a,b,h in N.fde_rows(image,{0x5a6a640,WRAP,FORMAT}):
        print(hex(a),hex(b),h,file=sys.stderr)
    cs = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    for pc in sorted(seen):
        if END <= pc <= STOP or WRAP <= pc < WRAP+144 or FORMAT <= pc < FORMAT+58:
            a = image.offset(pc)
            op = next(cs.disasm(image.blob[a:a+15],pc,count=1))
            print(hex(pc),op.bytes.hex(),op.mnemonic,op.op_str or '-',file=sys.stderr)


if __name__ == '__main__':
    main()
