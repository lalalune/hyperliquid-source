"""RE-009 history drains: exceptional edges into and out of deque destruction."""
from pathlib import Path
from tempfile import TemporaryDirectory
import runpy

here = Path(__file__).resolve().parent
prev = runpy.run_path(str(here.parent/'history-frames/check.py'))
base, run, sha, data, word, record, body, decode = (
    prev[k] for k in 'base run sha data word record body decode'.split())
probe = prev['old']['tables']['probe']
outer, guard = probe['outer'], probe['guard']
source = here.parent/'demotion-deque/layout.rs'
frames = {outer:(0x1383568,0x3d3b4c,None), guard:(0x137a2e4,0x3cf594,None)}
assert __debug__


def build():
    with TemporaryDirectory(dir='work') as td:
        obj = Path(td)/'layout.o'
        run('rustc','--crate-type=lib','--emit=obj','-Copt-level=3',
            '-Clink-dead-code',source,'-o',obj)
        rel = run('readelf','-Wr',obj)
        def rows(name):
            part = rel.split("Relocation section '.rela"+name+"'")[1].split('\n\n')[0]
            return [r.split() for r in part.splitlines()[2:]]
        def section(name):
            out = Path(td)/'bytes'
            run('objcopy','--dump-section',name+'='+str(out),obj)
            b = out.read_bytes()
            out.unlink()
            return b
        personality, = rows('.data.DW.ref.rust_eh_personality')
        assert int(personality[0],16)==0 and personality[2:]==[
            'R_X86_64_64','0'*16,'rust_eh_personality','+','0']
        eh = section('.eh_frame')
        symbols = probe['build'](source.read_text(encoding="utf-8"))
        result = {}
        for a in frames:
            raw, name, calls = symbols[a]
            assert (section(name),rows(name)) == (raw,calls)
            probe['compare'](a,body(a),symbols)
            fields = rows('.eh_frame')
            pc, = [int(r[0],16) for r in fields if r[4]==name]
            f = pc-8
            c = f+4-word(eh,f+4)
            frame, cie = record(eh,f),record(eh,c)
            table = '.gcc_except_table.'+name[6:]
            refs = {pc:name,f+17:table,c+19:'DW.ref.rust_eh_personality'}
            chosen = []
            for r in fields:
                k = int(r[0],16)
                if f<=k<f+len(frame) or c<=k<c+len(cie):
                    assert r[2:]==['R_X86_64_PC32','0'*16,refs.pop(k),'+','0']
                    assert word(eh,k)==0
                    chosen.append(r)
            assert not refs
            result[a] = raw,frame,cie,section(table),chosen,f,c
        return result,personality


def dispatch(a,f,table,g):
    raw = record(data,f)
    assert f+4-word(raw,4)==0x103d604 and f+8+word(raw,8)==a
    assert word(raw,12)==len(body(a)) and raw[16]==4
    assert f+17+word(raw,17)==table
    code = body(a)
    base['normalized'](a,code,g)
    ops = decode(a,code)
    def cleanup(ins):
        saved = 'r14' if g else 'rbx'
        join = 0x13a if g else 0x135
        assert ins[0x114].mnemonic=='mov' and ins[0x114].op_str==saved+', rax'
        assert [(ins[k].mnemonic,ins[k].op_str) for k in (0x117,0x11b,0x120,0x125,0x129,0x12d)] == [
            ('mov','rax, qword ptr [r12]'),('test','rax, rax'),
            ('mov','rdi, qword ptr [r12 + 8]'),('shl','rax, 5'),
            ('lea','rsi, [rax + rax*2]'),('xor','edx, edx')]
        assert ins[0x11e].mnemonic=='je' and ins[0x11e].operands[0].imm==a+join
        release = ins[0x12f]
        assert release.mnemonic=='call' and release.address+release.size+release.disp==0x64df4a0
        if g:
            assert ins[0x135].mnemonic=='jmp' and ins[0x135].operands[0].imm==a+join
            assert ins[0x137].mnemonic=='mov' and ins[0x137].op_str=='r14, rax'
            assert ins[join].mnemonic=='mov' and ins[join].op_str=='rdi, rbx'
            assert ins[0x13d].operands[0].imm==g
        resume = 0x145 if g else 0x138
        assert ins[resume-3].mnemonic=='mov' and ins[resume-3].op_str=='rdi, '+saved
        assert ins[resume].operands[0].imm==0x63f0a50
    cleanup(ops)
    for k in (0x11e,0x128,0x131,0x144 if g else 0x137):
        bad = bytearray(code)
        bad[k] ^= 1
        try:
            cleanup(decode(a,bad))
        except AssertionError:
            continue
        raise AssertionError(k)
    print('rejected changed capacity branch, size shift, release slot and resume register')
    lsda = data[table:table+(48 if g else 20)]
    print('drain',hex(a),sha(code),'FDE',hex(f),raw.hex(),'LSDA',hex(table),lsda.hex())
    head = bytes.fromhex('ff9b2d0126' if g else 'ffff0110')
    assert lsda.startswith(head)
    end = len(head)+head[-1]
    if g:
        assert lsda[end:] == b'\x7f'+bytes(4)
    def parse(b, verbose=False):
        i = len(head)
        def take():
            nonlocal i
            x = b[i]
            i += 1
            if x < 128:
                return x
            y = b[i]
            i += 1
            assert 0 < y < 128
            return (x&127)+128*y
        ranges = []
        cursor = 0
        while i<end:
            start,n,pad,action = [take() for _ in range(4)]
            assert start==cursor and start in ops and pad in ops
            cursor = start+n
            calls = [k for k,o in ops.items() if start<=k<cursor and o.mnemonic=='call']
            if verbose:
                print(hex(start),hex(cursor),'pad',hex(pad),action,'calls',list(map(hex,calls)))
            ranges.append((start,n,pad,action,tuple(calls)))
        assert cursor==len(code) and i==end
        return ranges
    ranges = parse(lsda,True)
    protected = [(calls,pad,action) for _,_,pad,action,calls in ranges if pad]
    assert protected == ([((0xa5,),0x137,0),((0xde,),0x114,0),((0x13d,),0x14a,1)]
                         if g else [((0xde,),0x114,0)])
    for k,i in ops.items():
        if k>=0x114 or k in (0xa5,0xde):
            print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
    rejected = 0
    for k in range(len(head),end):
        bad = bytearray(lsda)
        bad[k] ^= 1
        try:
            assert parse(bad)==ranges
        except (AssertionError,IndexError):
            rejected += 1
    assert rejected==head[-1]
    print('rejected call-site mutations',rejected)
    return raw[21:],lsda


if __name__=='__main__':
    print(sha(data),sha(source.read_bytes()),base['cs'].__version__,
          run('rustc','-Vv').strip(),run('readelf','--version').splitlines()[0])
    built,ref = build()
    assert (built,ref)==build()
    slot, = [r.split() for r in base['read']('-Wr').splitlines() if r.startswith('00000000064efa28 ')]
    assert slot[2:]==['R_X86_64_RELATIVE','5cad7b0'] and base['frames'][0x5cad7b0]==0x5cadd4f
    print(ref,slot,base['rels'])
    for a,desc in frames.items():
        prev['compare'](a,desc,built[a])
    assert dispatch(0x5252bc0,0x13374e0,0x39bd1c,0x51c0b00)==dispatch(
        0x52546f0,0x1337748,0x39be44,0x51c0e20)
    assert dispatch(0x51c0b00,0x132c75c,0x394b20,None)==dispatch(
        0x51c0e20,0x132c7b0,0x394b4c,None)
