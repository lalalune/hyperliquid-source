"""RE-009 #3910. Trace vector length on fold and drift-sort unwind."""
import io
import runpy
import subprocess as sp
import tempfile
from pathlib import Path
from types import SimpleNamespace

assert __debug__
here = Path(__file__).resolve().parent
f = SimpleNamespace(**runpy.run_path(str(here.parent/'family-fold/replay.py')))
f.external['destroy'] = 0x64e20a0
f.resolved[0x64e20a0] = 0x5d343c0
f.report()


def unwind(a, cases):
    ins = f.disasm(a)
    base = f.r['fde'][a][2]
    data = f.raw[base:base+128]
    stream = io.BytesIO(data)

    def uleb():
        v = shift = 0
        while True:
            b = stream.read(1)[0]
            v |= (b & 127) << shift
            if b < 128:
                return v
            shift += 7

    assert stream.read(1)==b'\xff'
    kind = stream.read(1)
    if kind==b'\x9b':
        uleb()
    else:
        assert kind==b'\xff'
    assert stream.read(1)==b'\x01'
    size = uleb()
    end = stream.tell()+size
    rows = []
    while stream.tell()<end:
        start,n,pad,action = (uleb() for _ in range(4))
        rows.append((a+start,a+start+n,a+pad if pad else 0,action))
        print('row',*map(hex,rows[-1]))
    assert stream.tell()==end
    print('LSDA',hex(base),data[:end].hex())
    for site,callee,landing in cases:
        call = ins[site]
        assert call.mnemonic=='call' and call.operands[0].imm==callee
        actual, = [(p,t) for lo,hi,p,t in rows if lo<=site<hi]
        assert actual==(landing,0)
        print('edge',hex(site),hex(callee),'pad',hex(landing))
    for v,i in ins.items():
        print(f'{v:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip())
    return ins


def check(ins, guard):
    for a,text in guard.items():
        i = ins[a]
        assert i.mnemonic+' '+i.op_str==text, (hex(a),i.op_str)
        damaged = bytearray(i.bytes)
        damaged[-1] ^= 1
        bad = next(f.md.disasm(damaged,a),None)
        assert bad is None or bad.mnemonic+' '+bad.op_str!=text
        print('rejected',hex(a),damaged.hex())


fold = unwind(0x5c40870,[(0x5c408d6,0x5c40d00,0x5c409ac),
                         (0x5c40935,0x5c40d00,0),(0x5c40966,0x5c40d00,0)])
check(fold,{0x5c4091b:'mov qword ptr [r13 + 0x18], rax',0x5c4091f:'inc r12',
            0x5c409af:'mov qword ptr [r15], r12',0x5c409b7:'call 0x5c410b0'})
collect = unwind(0x5c416e0,[(0x5c417ad,0x5c40870,0x5c41808),(0x5c417e2,0x5c415c0,0x5c417f3)])
check(collect,{0x5c41755:'mov qword ptr [rsp + 0x10], 0',0x5c41791:'lea rdx, [rsp + 0x10]',
               0x5c417fb:'call 0x5c410b0',0x5c4180e:'call 0x5c41650'})
sort = unwind(0x5c41320,[(0x5c413e8,0x5c41840,0x5c41428)])
check(sort,{0x5c4134c:'cmp rsi, 0x3d090',0x5c4135f:'cmovbe rbx, rax',
            0x5c41363:'cmp rbx, 0x81',0x5c41432:'jbe 0x5c4143c'})
check(sort,{0x5c413c5:'mov qword ptr [rsp + 0x10], 0',0x5c41437:'call 0x5c41140'})
with tempfile.TemporaryDirectory(dir='work') as t:
    tmp = Path(t)
    found = []
    for elf,sec in f.build(tmp):
        if 'drop_in_place$LT$alloc..vec..Vec' not in sec.name:
            continue
        for caller,a in [('driftsort_main',0x5c41140),('SpecFromIter',0x5c41650)]:
            for s in elf.iter_sections():
                if not s.name.startswith('.rela.text.') or caller not in s.name:
                    continue
                def symbol(x):
                    sym = elf.get_section_by_name('.symtab').get_symbol(x['r_info_sym'])
                    if sym['st_info']['type']=='STT_SECTION':
                        return elf.get_section(sym['st_shndx']).name
                    return sym.name
                names = [symbol(x)
                         for x in s.iter_relocations() if x['r_info_type']==4]
                print('caller',s.name,names)
                assert any(n==sec.name[6:] or n==sec.name for n in names)
                f.link(elf,sec,a)
                found.append(a)
    assert sorted(found)==[0x5c41140,0x5c41650]
    for file in Path('src/node115-owned-db-open').glob('*.rs'):
        data = file.read_text(encoding="utf-8")
        if file.name=='family.rs':
            assert data.count('pub(crate) fn wrap_families')==1
            data = data.replace('pub(crate) fn wrap_families','pub fn wrap_families')
        (tmp/file.name).write_text(data, encoding="utf-8")
    for opt in (0,3):
        cmd = ['rustc','--edition=2021','-Cpanic=unwind',f'-Copt-level={opt}']
        lib = tmp/'libdb.rlib'
        sp.run(cmd+['--crate-type=lib','--crate-name=db',tmp/'lib.rs','-o',lib],check=True)
        sp.run(cmd+[here/'probe.rs','--extern',f'db={lib}','-o',tmp/'probe'],check=True)
        output = sp.check_output([tmp/'probe'])
        expected = [' '.join(map(str,[n,k,int(k<n),*range(1,k+1)]))
                    for n in [0,1,2,11,12,20,21,32,64,129,257] for k in range(n+1)]
        assert output.decode().splitlines()==expected
        print('opt',opt,'prefix cases',len(expected),'mismatches 0',f.sha(output))
