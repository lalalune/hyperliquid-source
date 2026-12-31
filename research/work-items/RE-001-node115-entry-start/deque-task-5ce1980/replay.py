"""Identify scheduler deque task drops through relocation and unwind evidence."""
import contextlib
import hashlib
import io
from pathlib import Path
import runpy
import struct
import tempfile

from elftools.elf.elffile import ELFFile

root = Path(__file__).parent
previous = root.parent/'driver-release-5cf7eb0'
log = io.StringIO()
with contextlib.redirect_stdout(log):
    prior = runpy.run_path(str(previous/'replay.py'))
assert log.getvalue() == (previous/'offline.txt').read_text()
ctx, body, slot = prior['ctx'], prior['body'], prior['slot']
print(ctx['digest'], 'parent passed', hashlib.sha256(log.getvalue().encode()).hexdigest(), flush=True)
edge, window, run = ctx['edge'], ctx['window'], ctx['run']
edge(0x5cf881f,0x5ce1980)
queue = body(0x5ce1980,0x5ce1b05,'node115-w4-thinlto-rust-alloc-5ce1980')
single = body(0x5ce0ab0,0x5ce0af0,'node115-conc-w17-5ce0ab0')
rest = body(0x5ce0da0,0x5ce0e44,'node115-tokio-scheduler-5ce0da0')
slot(0x64df730,0x1680e60)
slot(0x64c5f20,0x4495a1)
metadata = window(0x64c5f20,24)
_,length,line,column = struct.unpack('<QQII',metadata)
assert (length,line,column)==(69,502,9)
path = window(0x4495a1,length)
assert path.endswith(b'/tokio/src/runtime/task/state.rs')
print('location',metadata.hex(),hashlib.sha256(path).hexdigest(),path[-31:].decode(),line,column, flush=True)
for site in (0x5ce1abc,0x5ce1adc,0x5ce0e2c):
    edge(site,0x5ce0ab0)
edge(0x5ce1aec,0x5ce0da0)
for site in (0x5ce1a0f,0x5ce1a83,0x5ce0def,0x5ce0ad7):
    a,b,c,d = ctx['md'].disasm(window(site,25),site)
    for ins,dest in [(a,0x94cff5),(b,0x64c5f20)]:
        assert ins.mnemonic=='lea' and ins.op_str.find('[rip ')>=0
        assert ins.address+ins.size+ins.operands[1].mem.disp==dest
    assert c.op_str=='esi, 0x27'
    edge(d.address,0x64df730)
for site in (0x5ce19e4,0x5ce1a54,0x5ce0dc4):
    load,call = ctx['md'].disasm(window(site-4,7),site-4)
    assert load.op_str=='rax, qword ptr [rdi + 0x10]'
    assert (call.mnemonic,call.op_str)==('call','qword ptr [rax + 0x10]')
for va,fde in [(0x5ce1980,0x13d2430),(0x5ce0da0,0x13d2304)]:
    offset = fde-ctx['elf'].get_section_by_name('.eh_frame')['sh_addr']
    assert any(row.startswith(f'{offset:08x} ') and f'pc={va:016x}..' in row
               for row in ctx['frames'].splitlines())
    ctx['fde'][va] = fde
    table,rows = ctx['lsda'](va)
    print(table.hex(), flush=True)
    for row in rows:
        print(*map(hex,row), flush=True)
    if va==0x5ce1980:
        assert [(x,z,w) for x,y,z,w in rows][:4]==[
            (0x5ce19e4,0x5ce1a9e,0),(0x5ce1a0f,0x5ce1aa2,0),
            (0x5ce1a54,0x5ce1aa0,0),(0x5ce1a83,0x5ce1acc,0)]

with tempfile.TemporaryDirectory() as tmp:
    out = Path(tmp)/'task.o'
    cmd = ['rustc','--edition=2021','--crate-name=task','--crate-type=lib',
           '-Copt-level=2','-Cllvm-args=-inline-threshold=100','-Crelocation-model=pie',
           '--emit=obj','task.rs','-o',out]
    run(cmd,cwd=root)
    obj = out.read_bytes()
    run(cmd,cwd=root)
    assert obj == out.read_bytes()
    print('two builds',hashlib.sha256(obj).hexdigest(), flush=True)
    test = Path(tmp)/'tests'
    run(['rustc','--edition=2021','--test','task.rs','-o',test],cwd=root)
    result = run([test],text=True)
    assert '1 passed; 0 failed' in result
    print('synthetic Rust count boundaries passed 0 63 64 127 128 MAX', flush=True)
elf = ELFFile(io.BytesIO(obj))
def section(prefix):
    s, = [s for s in elf.iter_sections() if s.name.startswith(prefix)]
    return s
one = section('.text._ZN4core3ptr31')
many = section('.text._ZN4core3ptr41')
message = section('.rodata..Lanon')
location = section('.data.rel.ro..Lanon')
assert message.data()==window(0x94cff5,39)
assert location.data()!=metadata
print('message',message.data().hex(),'local location differs',location.data().hex(), flush=True)
assert elf.get_section_by_name('.gcc_except_table.'+many.name[6:]).data()==table
print('slice LSDA equal',len(table), flush=True)
for sec,va,target,offsets in [(one,0x5ce0ab0,single,[42,49,60]),
                              (many,0x5ce0da0,rest,[82,89,100,141,154,160])]:
    raw = sec.data()
    placed = bytearray(raw)
    print(sec.name,raw.hex(), flush=True)
    rel = elf.get_section_by_name('.rela'+sec.name)
    syms = elf.get_section(rel['sh_link'])
    assert rel.num_relocations()==len(offsets)
    refs = [(2,message.name,0x94cff5),(2,location.name,0x64c5f20),
            (9,'panicking5panic',0x64df730),(4,one.name,0x5ce0ab0),
            (4,'_Unwind_Resume',0x63f0a50),(9,'panic_in_cleanup',0x64df4c0)]
    for r,off,(kind,name,dest) in zip(rel.iter_relocations(),offsets,refs):
        sym = syms.get_symbol(r['r_info_sym'])
        label = sym.name or elf.get_section(sym['st_shndx']).name
        assert label.endswith(name)
        assert (r['r_offset'],r['r_info_type'],r['r_addend'])==(off,kind,-4)
        print(off,kind,label,-4,hex(dest), flush=True)
        placed[off:off+4]=(dest-va-off-4).to_bytes(4,'little',signed=True)
    assert placed==target
    print('placed',placed.hex(),'raw equal',sum(a==b for a,b in zip(raw,target)),len(target),'masks 0', flush=True)
    for i in offsets+[raw.index(bytes.fromhex('48c1e806'))+3]:
        bad = placed.copy()
        bad[i] ^= 1
        assert bad!=target
        print('rejected flip',i, flush=True)
