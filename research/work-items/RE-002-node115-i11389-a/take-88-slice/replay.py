"""Place the shared slice and follow its two direct object edges."""
from pathlib import Path
import runpy
import subprocess
import tempfile

here = Path(__file__).resolve().parent
e = runpy.run_path(str(here.parent/'descending-pivot-88/link.py'))
sha = e['sha']
node = e['node']
body = e['helpers']['inputs']()
elf = node.read_bytes()
assert sha(elf) == e['helpers']['SHA']
lines = e['dynamic']()
slot = lambda addr: e['unique'](lines, 'R_X86_64_RELATIVE', addr)
release = ('_rjem_sdallocx', 9, slot('635de30'))
unwrap = ('unwrap_failed', 9, slot('1680c10'))
panic = ('panic_in_cleanup', 9, slot('1680cab'))
plt = subprocess.check_output(['objdump','-d','-j','.plt',node],text=True)
resume, = [int(s.split()[0],16) for s in plt.splitlines() if '<_Unwind_Resume@plt>:' in s]
slice_va, row, nav, dying = 0x2ee8820, 0x2ee7f30, 0x2ecf610, 0x2f0a890


def read(obj, flag):
    return subprocess.check_output(['readelf',flag,obj],text=True)


def section(obj, name):
    fields, = [s.split(']',1)[1].split() for s in read(obj,'-WS').splitlines()
               if '] '+name+' ' in s]
    assert fields[1] == 'PROGBITS'
    off,n = [int(x,16) for x in fields[3:5]]
    return obj.read_bytes()[off:off+n]


def location(obj, symbol):
    sec = '.data.rel.ro.' + symbol
    data = section(obj, sec)
    rel = read(obj,'-Wr').split("'.rela"+sec+"'")[1].splitlines()
    assert 'contains 1 entry' in rel[0]
    fields = rel[2].split()
    assert int(fields[0],16) == 0 and fields[2] == 'R_X86_64_64' and fields[-2:] == ['+','0']
    path = section(obj,'.rodata.str1.1')
    syms = read(obj,'-Ws').splitlines()
    sym, = [s.split() for s in syms if s.endswith(' '+fields[4])]
    assert int(sym[1],16) == 0 and int(sym[2]) == len(path) == 96
    assert '.rodata.str1.1 ' in next(s for s in read(obj,'-WS').splitlines()
                                      if s.strip().startswith('['+sym[6].rjust(2)+']'))
    assert path[-1] == 0 and len(data) == 24 and int.from_bytes(data[8:16],'little') == 95
    ptr = elf.index(path[:-1])
    assert elf.count(path[:-1]) == 1
    matches = [int(s.split()[0],16) for s in lines if 'R_X86_64_RELATIVE' in s
               and s.split()[-1] == f'{ptr:x}']
    choices = [x for x in matches if 0x63f2ba0 <= x < 0x64eea20 and elf[x-8192:x-8192+24] == data]
    print('copies',list(map(hex,choices)))
    refs = []
    for ins in e['md'].disasm(body(dying,938),dying):
        if ins.mnemonic == 'lea' and 'rip' in ins.op_str:
            dest = ins.address + ins.size + ins.disp
            if dest in choices:
                print(hex(ins.address),ins.bytes.hex(),ins.op_str,hex(dest))
                refs.append(dest)
    va, = refs
    print(rel[2],path,hex(ptr),hex(va),data.hex())
    return symbol,2,va


def compile_probe(tmp):
    source = (here.parent/'take-88-guards/take.rs').read_bytes() + (here/'owners.rs').read_bytes()
    Path(tmp,'j.rs').write_bytes(source)
    cmd = 'rustc +1.95.0 -O -Coverflow-checks=yes -Ccodegen-units=8 --crate-type=lib --emit=obj j.rs'
    print(cmd,sha(source))
    subprocess.run(cmd.split(),cwd=tmp,check=True)
    objs = list(e['build'](Path(tmp),''))
    def pick(fragment, unit=None):
        item, = [(f,s,q) for f,s,q in objs if fragment in s and
                 (unit is None or f'cgu.{unit}.' in f.name)]
        f,s,q = item
        print(f.name,sha(f.read_bytes()),s,len(q[0]),sha(q[0]))
        return item
    parent = pick('18from_iter_in_place')
    def edge(item,i,unit=None):
        name = item[2][1][i]['symbol'].removeprefix('.text.')
        child = pick(name,unit)
        assert child[1] == name
        return child
    root = edge(parent,0,1)
    print('collector reference',parent[2][1][0])
    tree = edge(root,2)
    element = edge(root,8,1)
    iterator = edge(element,1)
    spots = [location(iterator[0],root[2][1][i]['symbol']) for i in (4,6)]
    assert spots[0][2] != spots[1][2]
    return root,tree,element,iterator,spots


def check(item,va,bindings):
    pair = item[2]
    out = e['place'](va,pair,bindings)
    e['measure'](body,va,pair,out)
    return out


def run(tmp):
    root,tree,element,iterator,spots = compile_probe(tmp)
    first,last = spots
    binds = [release,release,(tree[1],4,nav),release,first,unwrap,last,unwrap,
             (element[1],4,row),('_Unwind_Resume',4,resume),panic]
    a = check(root,slice_va,binds)
    b = check(tree,nav,[release]*2)
    c = check(element,row,[release,(iterator[1],4,dying)])
    binds[4],binds[6] = (first[0],2,last[2]),(last[0],2,first[2])
    wrong = e['place'](slice_va,root[2],binds)
    assert wrong != a
    print('swapped locations fail', [i for i in range(len(a)) if wrong[i]!=a[i]])
    return a,b,c


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
        assert run(a) == run(b)
