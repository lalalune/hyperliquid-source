"""Offline object comparison for the wide detail writer."""
import json
from pathlib import Path
import runpy
import subprocess
import sys

here = Path(__file__).resolve().parent
work = Path(sys.argv[1])
work.mkdir(exist_ok=True, parents=True)
c = runpy.run_path(str(here.parent/'start-tracker/check.py'))['c']
get, digest, md = c['get'], c['digest'], c['md']
base, size = 0x5182640, 1304
target = get(base, size)
instructions = c['decode'](base, size)
for i in instructions:
    print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or '-')


def run(*args):
    return subprocess.check_output(args, text=True)


src = here.relative_to(Path.cwd())/'writer.rs'
flags = ['rustc', '--edition', '2021', '-O', '-C', 'overflow-checks=y']
print(run('objdump','--version').splitlines()[0],flags,src)
run(*flags,'--test',src,'-o',work/'test')
print(run(work/'test').strip())
for name in ['first','second']:
    obj = work/name
    run(*flags,'--emit=obj',src,'-o',obj)
assert obj.read_bytes() == (work/'first').read_bytes()
print('identical objects',digest(obj.read_bytes()))


def section(name):
    dest = work/'section'
    run('objcopy','-O','binary','-j',name,obj,dest)
    return dest.read_bytes()


text = section('.text.describe')
assert len(text) == size
print(run('objdump','-drw','-Mintel','-j','.text.describe',obj).split('Disassembly')[1].rstrip())
symbols = {}
for line in run('objdump','-t',obj).splitlines():
    fields = line.split()
    if len(fields)>=5 and fields[-3].startswith('.rodata'):
        symbols[fields[-1]] = fields[-3], int(fields[0],16)
rs = list(md.disasm(text,0))
assert sum(i.size for i in rs)==size
sites = {i.address+i.size-4:i for i in rs}
calls = dict(resolve=(0x64e5a60,0x3c087b0),format_inner=(0x64df6e8,0x141e3a0),
             round=(0x64e1890,0x63efe40),allocate=(0x64df480,0x6355830),
             handle_alloc_error=(0x64df498,0x141e264),unwrap_failed=(0x64df830,0x1680c10),
             panic_bounds_check=(0x64df620,0x1680cbf),panic_const_sub_overflow=(0x64df848,0x1681e40),
             release=(0x64df4a0,0x635de30),_Unwind_Resume=(0x63f0a50,None))
target_calls = {i.address+i.size+i.disp if i.bytes[0]==255 else i.operands[0].imm:i
                for i in instructions if i.mnemonic=='call'}
assert len(target_calls)==len(calls)==sum(i.mnemonic=='call' for i in rs)
refs = {}
for i in instructions:
    if '[rip ' in i.op_str:
        refs.setdefault(i.address+i.size+i.disp,[]).append(i.address)
constants = {0x451210:16,0x450170:16,0x459a60:8,0x459090:8,0x459360:8,
             0x458d58:8,0x458cd0:8,0x91b7c0:2048,0x45a124:4,0x45a1d0:4,0x433517:3}
for va,label in [(0x141e264,'handle_error'),(0x141e251,'handle_alloc_error'),
                 (0x6355830,'_rjem_malloc'),(0x635de30,'_rjem_sdallocx'),
                 (0x1689420,'Display'),(0x168a370,'Display'),
                 (0x141e3a0,'format_inner'),(0x1680cbf,'panic_bounds_check'),
                 (0x1680c10,'unwrap_failed'),(0x1681e40,'sub_overflow'),(0x63efe40,'round')]:
    c['registered'](va,label)
c['relative'](0x64df490,0x141e251)
wrapper=list(md.disasm(get(0x141e264,21),0x141e264))
for i in wrapper:
    print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
assert wrapper[2].op_str=='rdi, rdi' and wrapper[2].mnemonic=='test'
assert wrapper[3].mnemonic=='jne' and wrapper[3].operands[0].imm==0x141e273
assert wrapper[-1].mnemonic=='call' and wrapper[-1].address+wrapper[-1].size+wrapper[-1].disp==0x64df490
assert text[0x4b7:0x4c1]==get(0x5182b28,10)==bytes.fromhex('bf01000000be09000000')
records = []
covered = set()
controls = 0


def equal(a,b):
    global controls
    assert a==b
    bad=bytearray(a)
    bad[-1]^=1
    try:
        assert bad==b
    except AssertionError:
        print("rejected operand mutation",controls,len(a))
    else:
        raise AssertionError("accepted changed operand")
    controls+=1


for row in run('objdump','-r','-j','.text.describe',obj).split('OFFSET')[1].splitlines()[1:]:
    if not row.strip():
        continue
    offset,kind,symbol = row.split()
    off=int(offset,16)
    i=sites[off]
    assert symbol.endswith('-0x0000000000000004') and text[off:off+4]==bytes(4)
    symbol=symbol.split('-')[0]
    rec=dict(offset=off,kind=kind,symbol=symbol,addend=-4)
    if i.mnemonic=='call':
        label,=[k for k in calls if k in symbol]
        slot,dest=calls[label]
        t=target_calls[slot]
        equal(i.bytes[:-4],t.bytes[:-4])
        assert kind==('R_X86_64_PLT32' if dest is None else 'R_X86_64_GOTPCREL')
        if dest is not None:
            c['relative'](slot,dest)
        rec.update(role=label,target_site=t.address,target_operand=slot,relative_destination=dest)
        if label=='handle_alloc_error':
            rec.update(via='raw_vec::handle_error',second_slot=0x64df490,second_destination=0x141e251)
        covered.add(label)
    elif symbol in symbols:
        assert kind=='R_X86_64_PC32'
        seg,start=symbols[symbol]
        raw=section(seg)[start:]
        va,=[a for a,n in constants.items() if raw[:n]==get(a,n)]
        n=constants[va]
        equal(raw[:n],get(va,n))
        rec.update(role='constant',target_va=va,target_sites=refs[va],size=n,
                   compiler_data_sha256=digest(raw[:n]))
        covered.add(va)
    elif 'Display' in symbol:
        slot,dest=(0x64df6c8,0x1689420) if '3num' in symbol else (0x64dfee8,0x168a370)
        c['relative'](slot,dest)
        rec.update(role='formatter',target_slot=slot,target_sites=refs[slot],relative_destination=dest)
    else:
        assert symbol.startswith('.data.rel.ro.')
        rec.update(role='unmatched panic location')
    records.append(rec)
assert covered==set(constants)|set(calls)
assert len(records)==36
equal(text[0x48a:0x492]+text[0x49b:0x49c],get(0x7db4e1,9))
for off in [0,0x48a,size-1]:
    bad=bytearray(text)
    bad[off]^=1
    assert digest(bad)!=digest(text)
    print('rejected compiler digest mutation',off)
result=dict(label='orderbook TWAP wide detail describe',start=base,size=size,end=base+size,
            target_sha256=digest(c['data']),target_body_sha256=digest(target),
            source_sha256=digest(src.read_bytes()),compiler_body_sha256=digest(text),
            compiler_hex=text.hex(),source_size=len(text),raw_equal_bytes=sum(a==b for a,b in zip(text,target)),
            raw_equal=text==target,masks=[],relocations=records,operand_controls=controls)
(work/'candidate.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
print('raw equal',result['raw_equal_bytes'],size,'operand controls',controls)
