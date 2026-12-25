"""Compare peer poll completion and suspension through the outer caller."""
from pathlib import Path
import sys
import subprocess

sys.path.insert(0,str(Path(__file__).resolve().parent.parent/'rpc-peer-waker'))
from waker import X,N,TIMER,SITES,inputs,prefix,setup,register,AFTER,TABLE,run,require,native
from suspend import BASE,FIELDS,TAGS


def observe(row,saved,elapsed,tls,bad,count,seen):
    m = setup(row,saved,elapsed,set())
    require(register(m,0,0,0,set())==(0,42,'0.41'),'clone')
    r,mem = m.regs,m.memory
    m.real |= {0x5a52490,0x5ceafd0}
    mem.statics[0x64dfe40] = 0x5ceafd0
    releases = []
    def drop(vm):
        releases.append(r[X.RDI])
    m.slots[TABLE+152] = drop
    require(mem.read(N.CONFIG,8)==8,'count after registration')
    mem.write(N.CONFIG,8,count)
    if bad:
        mem.write(TIMER+88,1,bad)
    pc = run(m,AFTER,{0x5cf2eae,0x5cf2f06,0x5cf2f63},seen)
    restored = 0
    if pc == 0x5cf2eae:
        # Model FS reads and capture FS stores for an initialized worker.
        seen.add(pc)
        r[X.RCX] = tls
        pc = run(m,0x5cf2eb4,{0x5cf2ed6,0x5cf2f06},seen)
        if pc == 0x5cf2ed6:
            seen.update((pc,0x5cf2ee0))
            run(m,0x5cf2edc,{0x5cf2ee0},seen)
            restored = 256*(r[X.RCX]&255)+1
            pc = 0x5cf2ee5
    if pc == 0x5cf2f63:
        return 'error'
    run(m,pc,{0x5a2f986},seen)
    al = r[X.RAX]&255
    run(m,0x5a2f986,{0x5a86a2a},seen)
    require((r[X.RAX]&255)==al,'wrapper return')
    stop = run(m,0x5a86a2a,{0x5a85306,0x5a888d2},seen)
    if stop==0x5a888d2:
        require(tuple(mem.read(BASE+k,1) for k in FIELDS)==TAGS,'suspend tags')
    require(releases in ([],[42]),'callback data')
    return f'{al} {restored} {mem.read(N.CONFIG,8)} {len(releases)} {mem.read(TIMER+112,1)} {mem.read(BASE+0x340,1)} {stop:x}'


def main():
    image = X.load_image()
    require(image.relative()[0x64dfe40]==0x5ceafd0,'cleanup relocation')
    saved = prefix(image,SITES[1],set())
    seen,rows = set(),[]
    for row in inputs(image):
        cases = [(0,1,0,8),(1,1,0,8)]
        if row[0]==0:
            cases += [(0,2,0,8),(1,1,1,8),(1,1,255,8),(0,1,255,8),(1,1,0,3),(0,1,0,3)]
        for case in cases:
            result = observe(row,saved,*case,seen)
            print(row[0],row[2],*case,result)
            rows.append((case,result))
    require(len(rows)==78,'count')
    data = ''.join('%d %d %d %d\n'%case for case,_ in rows)
    actual = subprocess.check_output([sys.argv[1]],input=data,text=True).splitlines()
    require(actual==[out for _,out in rows],'Rust comparison')
    native(image,{image.fde(a)[0] for a in seen},seen)


if __name__ == '__main__':
    main()
