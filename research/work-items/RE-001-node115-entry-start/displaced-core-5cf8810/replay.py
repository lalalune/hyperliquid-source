"""Follow the checked restore call to the displaced-object drop FDE."""
import contextlib
import hashlib
import io
from pathlib import Path
import re
import runpy
import tempfile

from elftools.elf.elffile import ELFFile

root = Path(__file__).parent
caller = root.parent / 'core-return-5cfc620'
log = io.StringIO()
with contextlib.redirect_stdout(log):
    ctx = runpy.run_path(str(caller / 'replay.py'))
assert log.getvalue() == (caller / 'offline.txt').read_text()
print('caller replay passed', ctx['digest'], flush=True)
print('caller log SHA256', hashlib.sha256(log.getvalue().encode()).hexdigest(), flush=True)
base = 0x5cf8810
end = 0x5cf888a
ctx['edge'](0x5cfc65d, base)
for start, stop in [(base,end), (0x5ce1980,0x5ce1b05), (0x5cf7eb0,0x5cf7f62),
                    (0x1680cab,0x1680cbf), (0x635de30,0x635ded5)]:
    line, = re.findall(rf'^\w+ .* FDE .* pc={start:016x}\.\.{stop:016x}$', ctx['frames'], re.M)
    print(line, flush=True)
for slot, target in [(0x64df4a0,0x635de30), (0x64df4c0,0x1680cab)]:
    line, = re.findall(rf'^{slot:016x} .*$', ctx['relocs'], re.M)
    assert line.split()[2:] == ['R_X86_64_RELATIVE', f'{target:x}']
    print(line, flush=True)
ctx['show'](base,end)
table, rows = ctx['lsda'](base)
print('LSDA', table.hex(), flush=True)
for row in rows:
    print(*map(hex,row), flush=True)
assert rows == [(base+12,base+20,base+68,0),(base+20,base+100,0,0),
                (base+100,base+108,base+116,1),(base+108,end,0,0)]

def build(src, out):
    ctx['run'](['rustc','--edition=2021','--crate-name=displaced','--crate-type=lib',
                '-O','-C','relocation-model=pie','--emit=obj',src,'-o',out])
    return out.read_bytes()

with tempfile.TemporaryDirectory() as tmp:
    out = Path(tmp)/'probe.o'
    source = root/'discard.rs'
    obj = build(source,out)
    assert obj == build(source,out)
    print('two builds',hashlib.sha256(obj).hexdigest(), flush=True)
    alt = Path(tmp)/'alt.rs'
    alt.write_text(source.read_text().replace('!= 3','!= 2'))
    bad = ELFFile(io.BytesIO(build(alt,out))).get_section_by_name('.text.discard').data()

elf = ELFFile(io.BytesIO(obj))
raw = elf.get_section_by_name('.text.discard').data()
exception = elf.get_section_by_name('.gcc_except_table.discard').data()
target = ctx['window'](base,end-base)
print('raw',raw.hex(),'LSDA',exception.hex(), flush=True)
assert exception == table and len(raw) == len(target)
assert len(bad) == len(raw)
diff = [i for i in range(len(raw)) if raw[i]!=bad[i]]
print('changed tag',diff, flush=True)
assert diff == [46,97] and all(target[i]==3 and bad[i]==2 for i in diff)
rel = elf.get_section_by_name('.rela.text.discard')
symbols = elf.get_section(rel['sh_link'])
expected = [(16,4,'8elements',0x5ce1980),(40,9,'free_block',0x64df4a0),
            (64,4,'5state',0x5cf7eb0),(91,9,'free_block',0x64df4a0),
            (104,4,'5state',0x5cf7eb0),(112,4,'_Unwind_Resume',0x63f0a50),
            (118,9,'panic_in_cleanup',0x64df4c0)]
assert rel.num_relocations()==len(expected)
placed = bytearray(raw)
for r,(off,kind,tag,dest) in zip(rel.iter_relocations(),expected):
    sym = symbols.get_symbol(r['r_info_sym'])
    name = sym.name or elf.get_section(sym['st_shndx']).name
    assert tag in name and (r['r_offset'],r['r_info_type'],r['r_addend'])==(off,kind,-4)
    print(hex(off),kind,name,-4,hex(dest), flush=True)
    ctx['edge'](base+off-(2 if kind==9 else 1),dest)
    placed[off:off+4]=(dest-base-off-4).to_bytes(4,'little',signed=True)
print('placed',placed.hex(),'target',target.hex(), flush=True)
assert placed == target
for buf,ref,offset in [(placed,target,104),(bytearray(exception),table,7)]:
    corrupt = buf.copy()
    corrupt[offset] ^= 1
    assert corrupt != ref
    print('rejected bit flip',len(buf),offset, flush=True)
print('raw equal',sum(a==b for a,b in zip(raw,target)),'placed',len(target),'masks 0 LSDA',len(table), flush=True)
