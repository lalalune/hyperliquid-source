"""Interpret queue selection on the peer refresh path using synthetic wheel state."""
from pathlib import Path
import sys
import subprocess

sys.path.insert(0, str(Path(__file__).resolve().parent.parent/'rpc-peer-ticks'))
from ticks import X, TIMER, SITES, inputs, prefix, suspend, ticks, run, require, native, QUEUE

LEVELS = X.HEAP_BASE + 0x310000
OLD = LEVELS + 0x2000
ENTRY = TIMER + 32
INSERT = 0x5cf6880
RETURN = 0x5cf2e4b
EMPTY = (1 << 64) - 1


def enqueue(m, now, seen, control=''):
    r, mem = m.regs, m.memory
    lock = r[X.RDI]
    tick = r[X.RDX]
    m.real |= {INSERT}
    mem.put_bytes(lock,bytes(0x31))
    mem.write(lock+8,8,LEVELS)
    mem.write(lock+16,8,now)
    mem.write(lock+40,8,1)  # no earlier wake requested
    mem.put_bytes(LEVELS,bytes(6*0x410))
    for level in range(6):
        mem.write(LEVELS+level*0x410+0x400,8,level)
    run(m,QUEUE,{INSERT},seen)
    require((r[X.RDI],r[X.RSI]) == (lock+8,ENTRY),'wheel arguments')
    require([mem.read(ENTRY+j,8) for j in (16,24)] == [tick,tick], 'tick stores')
    if control == 'sentinel':
        mem.write(ENTRY+24,8,EMPTY)
        run(m,INSERT,{0x5cf695d},seen)
        return 'sentinel'
    pc = run(m,INSERT,{0x5cf68df,0x5cf6958},seen)
    if pc == 0x5cf68df:
        tier = r[X.RAX]
        base = LEVELS+tier*0x410
        if control == 'shift':
            mem.write(base+0x400,8,11)
            run(m,pc,{0x5cf69b2},seen)
            return 'shift'
        run(m,pc,{0x5cf6914},seen)
        bucket = r[X.RDI]
        pair = base+16*bucket
        require(r[X.RAX] == pair,'bucket pointer')
        if control == 'duplicate':
            mem.write(pair,8,ENTRY)
            run(m,0x5cf6914,{0x5cf6976},seen)
            return 'duplicate'
        old = OLD if control == 'occupied' else 0
        if old:
            mem.write(old,8,0)
            mem.write(old+8,8,0)
            for off in (0,8):
                mem.write(pair+off,8,old)
            mem.write(base+0x408,8,1 << bucket)
        run(m,0x5cf6914,{0x5cea8d5},seen)
        require((r[X.RAX],r[X.RDX]) == (0,tick),'pending return')
        require([mem.read(pair+j,8) for j in (0,8)] == [ENTRY,old or ENTRY],'links')
        require([mem.read(ENTRY+j,8) for j in (0,8)] == [0,old],'next')
        require(not old or mem.read(old,8) == ENTRY,'previous')
        require(mem.read(base+0x408,8) == 1 << bucket,'occupancy')
        result = f'{tier}/{bucket}'
    else:
        run(m,pc,{0x5cea8d5},seen)
        require((r[X.RAX],r[X.RDX]) == (1,ENTRY),'elapsed return')
        result = 'ready'
    run(m,0x5cea8d5,{RETURN},seen)
    require(mem.read(lock,1) == 0,'unlock')
    require(mem.read(ENTRY+24,8) == (EMPTY if result == 'ready' else tick),'status')
    if result == 'ready':
        require(mem.read(ENTRY+56,1) == 0,'completion')
    return result


def main():
    image = X.load_image()
    saved = prefix(image,SITES[1],set())
    seen, cases = set(), []
    for i,args,error in inputs(image):
        def sample(now,control='',override=None):
            m,end = suspend(i,args,error,saved,set())
            if override is not None:
                end = (override//1000,override%1000*1000000)
            tick = ticks(m,end,(0,0),set())
            now = tick if now is None else now
            result = enqueue(m,now,seen,control)
            print(i,error,tick,now,control or 'fresh',result)
            if control in ('','occupied'):
                cases.append((tick,now,result))
        sample(0)
        if i == 0:
            sample(None)
            sample(5001)
            sample(4999,'occupied')
            for k in range(6,37,6):
                for tick in ((1<<k)-1,1<<k):
                    sample(0,override=tick)
            for control in ('duplicate','sentinel','shift'):
                sample(0,control)
    require(len(cases) == 51,'cases')
    data = ''.join(f'{tick} {now}\n' for tick,now,_ in cases)
    actual = subprocess.check_output([sys.argv[1]],input=data,text=True).splitlines()
    require(actual == [row[2] for row in cases],'Rust differential')
    native(image,{image.fde(a)[0] for a in seen},seen)


if __name__ == '__main__':
    main()
