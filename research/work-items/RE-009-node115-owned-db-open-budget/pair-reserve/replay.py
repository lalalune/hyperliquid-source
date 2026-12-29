"""RE-009 #3910. Pair allocation and reserve, including the exception table."""
import io
import runpy
import subprocess as sp
import tempfile
from pathlib import Path
from types import SimpleNamespace

assert __debug__
here = Path(__file__).resolve().parent
f = SimpleNamespace(**runpy.run_path(str(here.parent/'family-fold/replay.py')))
f.external.update({'malloc':0x64df480, '12handle_error':0x64df498,
                   'do_reserve_and_handle':0x5c415c0, '11finish_grow':0x5c414d0,
                   'ptr89drop_in_place':0x5c41650, 'destroy':0x64e20a0})
f.resolved.update({0x64df480:0x6355830,0x64df498:0x141e264,0x64e20a0:0x5d343c0})


def build(tmp):
    prefix = (here.parent/'iterator-release/release.rs').read_text(encoding="utf-8").split('#[no_mangle]')[0]
    assert prefix.startswith('#![cfg_attr(not(probe), no_std)]\n')
    source = prefix.split('\n',1)[1] + (here.parent/'family-fold/pairs.rs').read_text(encoding="utf-8")
    (tmp/'pairs.rs').write_text(source, encoding="utf-8")
    cmd = ['rustc','--edition=2021','-O','-Coverflow-checks=yes','--crate-type=staticlib',
           '-Ccodegen-units=16','-Clto=thin','pairs.rs']
    print('combined',f.sha(source.encode()),*cmd)
    sp.run(cmd,cwd=tmp,check=True)
    sp.run(['ar','x','libpairs.a'],cwd=tmp,check=True)
    for obj in sorted(tmp.glob('pairs.pairs.*.o')):
        elf = f.ELFFile(io.BytesIO(obj.read_bytes()))
        for sec in elf.iter_sections():
            if sec.name.startswith('.text.'):
                yield elf,sec


def table(elf,sec,a,n):
    name = '.gcc_except_table.'+sec.name[6:]
    data = elf.get_section_by_name(name).data()
    assert not elf.get_section_by_name('.rela'+name)
    base = f.r['fde'][a][2]
    assert base and len(data)==n and data==f.raw[base:base+n]
    print('LSDA',hex(base),data.hex())
    for i in range(n):
        bad = bytearray(data)
        bad[i] ^= 1
        assert bad!=f.raw[base:base+n]
    print('rejected LSDA changes',n)


if __name__=='__main__':
    f.report()
    with tempfile.TemporaryDirectory(dir='work') as t:
        sections = list(build(Path(t)))
        for key,a in [('do_reserve_and_handle',0x5c415c0),('_ZN98_',0x5c416e0)]:
            (elf,sec), = [(e,s) for e,s in sections if key in s.name]
            f.link(elf,sec,a)
        table(elf,sec,a,52)
        for key,dest in [('do_reserve_and_handle',0x5c415c0),('ptr89drop_in_place',0x5c41650),
                         ('_ZN102_',0x5c40870),('_ZN99_',0x5c410b0)]:
            refs = [elf.get_section_by_name('.symtab').get_symbol(r['r_info_sym']).name
                    for r in elf.get_section_by_name('.rela'+sec.name).iter_relocations()]
            sym, = {s for s in refs if key in s}
            (e,s), = [(e,s) for e,s in sections if s.name.endswith('.'+sym)]
            print('bound',hex(dest),sym)
            if key!='do_reserve_and_handle':
                f.link(e,s,dest)
        caller = f.disasm(0x5c409d0)[0x5c40a1a]
        assert caller.mnemonic == 'call' and caller.operands[0].imm == a
        print(hex(caller.address),caller.bytes.hex(),caller.mnemonic,caller.op_str)
        for key,va in [('_ZN136_',0x5c409d0),('11finish_grow',0x5c414d0)]:
            obj, = [s for e,s in sections if key in s.name]
            target = f.extent(va)
            assert len(obj.data()) != len(target)
            print('unmatched',hex(va),len(obj.data()),f.sha(obj.data()),len(target),f.sha(target))
    with tempfile.TemporaryDirectory(dir='work') as t:
        old, = [s for e,s in f.build(Path(t)) if '_ZN98_' in s.name]
        print('rlib before',len(old.data()),f.sha(old.data()))
        assert len(old.data()) == 343
