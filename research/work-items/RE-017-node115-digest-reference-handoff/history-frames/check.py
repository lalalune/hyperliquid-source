"""Static #115 unwind comparison for both history iterators and their owners."""
from pathlib import Path
from tempfile import TemporaryDirectory
import runpy
import subprocess

here = Path(__file__).resolve().parent
old = runpy.run_path(str(here.parent / 'demotion-nested/check.py'))
base, run, sha, body, decode = (old[k] for k in 'base run sha body decode'.split())
data = base['data']
assert __debug__
# FDE VA, LSDA VA, symbol fragment
owners = {0x57db080:(0x1378280,0x3ce9a8,'layout..Nested'),
          0x57d86d0:(0xf94628,None,'layout..Map$LT$12_usize')}
iters = {0x51dfbc0:(0x132ee58,0x395d54,'next_large'),
         0x51dda90:(0x132eb88,0x395ca0,'next_small')}


def word(b, p):
    return int.from_bytes(b[p:p+4], 'little', signed=True)


def record(b, p):
    n = word(b,p)+4
    assert n > 8 and len(b[p:p+n]) == n
    return b[p:p+n]


def build(folder, group):
    src = here.parent / folder / 'layout.rs'
    opts = ['-Copt-level=2'] if folder == 'demotion-nested' else [
        '-Copt-level=3','-Cllvm-args=-dse-memoryssa-walklimit=1']
    with TemporaryDirectory(dir='work') as td:
        root = Path(td)
        (root/'layout.rs').write_bytes(src.read_bytes())
        cmd = ['rustc','--crate-type=staticlib','--emit=obj','-Clto=thin',
               '-Coverflow-checks=yes','-Csave-temps',*opts,'layout.rs']
        subprocess.run(cmd, cwd=root, check=True)
        obj, = sorted(root.glob('*layout*-cgu.*.rcgu.o'))
        def section(name):
            dest = root/'out'
            run('objcopy','--dump-section',name+'='+str(dest),obj)
            raw = dest.read_bytes()
            dest.unlink()
            return raw
        rel = run('readelf','-Wr',obj)
        def rows(s):
            chunk = rel.split("Relocation section '.rela"+s+"'")[1].split('\n\n')[0]
            return [r.split() for r in chunk.splitlines()[2:]]
        rows_eh = rows('.eh_frame')
        eh = section('.eh_frame')
        result = {}
        for a, (_, table, key) in group.items():
            if group is iters:
                sym, = [r[4] for r in rows('.text.'+key) if 'dying_next' in r[4]]
            else:
                sym, = [r[4] for r in rows_eh if r[4].startswith('.text.') and key in r[4]]
            pc, = [int(r[0],16) for r in rows_eh if r[4] == sym]
            f = pc-8
            c = f+4-word(eh,f+4)
            frame, cie = record(eh,f), record(eh,c)
            expect = {pc:sym}
            lsda = b''
            if table:
                expect[c+19] = 'DW.ref.rust_eh_personality'
                expect[f+17] = '.gcc_except_table.'+sym[6:]
                lsda = section(expect[f+17])
            selected = []
            for r in rows_eh:
                off = int(r[0],16)
                if f <= off < f+len(frame) or c <= off < c+len(cie):
                    assert r[2:] == ['R_X86_64_PC32','0'*16,expect.pop(off),'+','0']
                    assert word(eh,off) == 0
                    selected.append(r)
            assert not expect
            result[a] = (section(sym),frame,cie,lsda,selected,f,c)
        return sha(src.read_bytes()),cmd,result


def compare(a, desc, built):
    f, lsda, _ = desc
    raw, frame, cie, table, rows, pos, cpos = built
    c = f+4-word(data,f+4)
    assert c == (0x103d604 if lsda else 0xca6ed8)
    assert pos+4-word(frame,4) == cpos
    assert len(raw) == len(body(a)) == word(frame,12)
    assert frame[16] == (4 if lsda else 0)
    print(hex(a),sha(body(a)),sha(raw),rows)
    for label, va, obj, refs in [
        ('CIE',c,cie,{19:0x64efa28} if lsda else {}),
        ('FDE',f,frame,{4:c,8:a,**({17:lsda} if lsda else {})})]:
        target = record(data,va)
        patched = bytearray(obj)
        for k,dst in refs.items():
            delta = va+k-dst if k == 4 else dst-(va+k)
            patched[k:k+4] = delta.to_bytes(4,'little',signed=True)
        print(label,hex(va),target.hex(),obj.hex(),refs,'raw equal',
              sum(x==y for x,y in zip(target,obj)),len(target))
        assert target == patched
        for i in range(len(target)):
            bad = bytearray(target)
            bad[i] ^= 1
            assert bad != patched
    if lsda:
        assert table == data[lsda:lsda+len(table)]
        print('LSDA',hex(lsda),table.hex())
    if a in iters:
        assert table[:4] == bytes.fromhex('ffff0110') and len(table)==20
        stream = iter(table[4:])
        def take():
            x = next(stream)
            return x if x < 128 else (x&127)+128*next(stream)
        ranges = [[take() for _ in range(4)] for _ in range(3)]
        assert ranges == [[0,908,0,0],[908,13,936,0],[921,17,0,0]]
        for origin, code in [('target',body(a)),('rust',raw)]:
            ops = decode(a,code)
            for start,size,pad,action in ranges:
                assert start in ops and (start+size in ops or start+size == len(code))
                calls = [k for k,i in ops.items() if start <= k < start+size and i.mnemonic=='call']
                print(origin,hex(start),size,hex(pad),[(hex(k),ops[k].bytes.hex()) for k in calls])
                if pad:
                    assert calls == [0x393] and ops[pad].mnemonic == 'ud2'
                    assert ops[pad].bytes == b'\x0f\x0b'
            assert ops[0x3a2].mnemonic == 'call'
            if origin == 'target':
                for k in (0x393,0x3a2):
                    i = ops[k]
                    assert i.address+i.size+i.disp == 0x64df830
        for i in range(len(table)):
            bad = bytearray(table)
            bad[i] ^= 1
            assert bad != data[lsda:lsda+len(table)]
    print('rejected one-bit changes at every CIE/FDE byte')


if __name__ == '__main__':
    print(sha(data),base['cs'].__version__,run('rustc','-Vv').strip(),run('readelf','--version').splitlines()[0])
    row, = [s for s in base['read']('-Wr').splitlines() if s.startswith('00000000064efa28 ')]
    assert row.split()[2:] == ['R_X86_64_RELATIVE','5cad7b0']
    print(row)
    for folder, group in [('history-iterators',iters),('demotion-nested',owners)]:
        result = build(folder,group)
        assert result == build(folder,group)
        print(folder,result[:2])
        for a, desc in group.items():
            compare(a,desc,result[2][a])
    # Equal text sizes do not guarantee equal unwind programs.
    control = build('history-iterators', owners)[2]
    for a,(f,table,_) in owners.items():
        raw, frame = control[a][:2]
        start = 21 if table else 17
        assert len(raw) == len(body(a)) and frame[start:] != record(data,f)[start:]
        print('O3 owner control',hex(a),len(raw),frame.hex(),'CFI differs')
