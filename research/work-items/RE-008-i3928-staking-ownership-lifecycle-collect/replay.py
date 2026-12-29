#!/usr/bin/env python3
"""Fresh offline Rust builds, complete helper comparison, and authored tests only."""
import hashlib, importlib.util, json, os, struct, subprocess, sys, tempfile
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = 0x3db7f00
END = 0x3db81ce
PARSER = ROOT/'research/work-items/RE-008-node115-link-staking-second-write-exits/verify.py'
spec = importlib.util.spec_from_file_location('image115', PARSER)
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
im = m.Image((ROOT/'artifacts/node/115/hl-node').read_bytes())
assert im.by_start[BASE]['end'] == END
original = im.read(BASE, END-BASE)
sys.path.insert(0,str(ROOT/'tools'))
import unwind_compare_115 as unwind
target_frame=unwind.Image(im.data,unwind.TARGET_NAMES).frame(BASE)
assert target_frame['sites']==[(44,6,679,0),(50,668,0,0)]
assert target_frame['lsda'].hex()=='ffff010a2c06a70500329c050000'
assert target_frame['personality']=='rust_eh_personality'
# Nonallocating boundary check: the target's immediate is floor(isize::MAX/48).
limit=((1<<63)-1)//48
assert limit==0x2aaaaaaaaaaaaaa
for n in [0,1,limit-1,limit,limit+1,(1<<59),(1<<63)-1,(1<<64)-1]:
    assert (n<=limit)==(n*48<=(1<<63)-1)

ins = list(im.md.disasm(original, BASE))
assert sum(i.size for i in ins) == len(original)
starts = {i.address for i in ins}
cfg = []
for i in ins:
    if i.mnemonic.startswith('j'):
        assert i.operands[0].imm in starts
        cfg.append([hex(i.address), i.mnemonic, hex(i.operands[0].imm)])
# Source names bind to independently established allocator/import roles, never
# choose a destination by searching for equality of this helper.
bindings = {'handle_error': 0x64df498, '_rjem_malloc': 0x64df480,
            '_rjem_sdallocx': 0x64df4a0, '_Unwind_Resume': 0x63f0a50}
for slot, target in [(0x64df498,0x141e264),(0x64df480,0x6355830),(0x64df4a0,0x635de30)]:
    assert im.relocs()[slot] == ('RELATIVE',target)
plt = list(im.md.disasm(im.read(0x63f0a50,6),0x63f0a50))[0]
assert plt.mnemonic == 'jmp'
slot = plt.address + plt.size + plt.operands[0].mem.disp
assert im.relocs()[slot][1] == '_Unwind_Resume'
# Every selected call is decoded from its containing FDE, not an arbitrary byte.
xrefs=[]
for caller, site, callee in [(0x3c3d480,0x3c3eddf,0x387d5c0),(0x387d5c0,0x387d5ec,BASE)]:
    f=im.by_start[caller]
    call=next(i for i in im.md.disasm(im.read(caller,f['end']-caller),caller) if i.address==site)
    assert call.mnemonic=='call' and call.operands[0].imm==callee
    xrefs.append({'caller':hex(caller),'end':hex(f['end']),'site':hex(site),'callee':hex(callee),'bytes':call.bytes.hex()})
raw='\n'.join(f'{i.address:#x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in ins)+'\n'
record={'target_sha256':m.PIN,'start':hex(BASE),'end':hex(END),'file_offset':hex(im.off(BASE)),
        'body_sha256':hashlib.sha256(original).hexdigest(),'fde':im.by_start[BASE],
        'cfg':cfg,'xrefs':xrefs,'bindings':{k:hex(v) for k,v in bindings.items()},
        'parser_sha256':hashlib.sha256(PARSER.read_bytes()).hexdigest(),
        'unwind_parser_sha256':hashlib.sha256((ROOT/'tools/unwind_compare_115.py').read_bytes()).hexdigest(),
        'unwind':{k:v.hex() if isinstance(v,bytes) else v for k,v in target_frame.items()}}
# Use JSON's representation consistently for tuple-valued parser records.
record=json.loads(json.dumps(record))
if '--record' in sys.argv:
    (HERE/'observations.json').write_text(json.dumps(record,indent=2)+'\n', encoding="utf-8")
    (HERE/'original.txt').write_text(raw, encoding="utf-8")
else:
    assert record==json.loads((HERE/'observations.json').read_text(encoding="utf-8"))
    assert raw==(HERE/'original.txt').read_text(encoding="utf-8")
version=subprocess.check_output(['rustc','--version'],text=True).strip()
assert version.startswith('rustc 1.95.0 '),version
out=ROOT/'work/worker35-lifecycle';out.mkdir(parents=True,exist_ok=True)
run=Path(tempfile.mkdtemp(prefix='collect-',dir=out))
reports=[]
for number in range(2):
    target=run/str(number)
    cmd=['cargo','rustc','--offline','--locked','--release','--jobs','2','--manifest-path',str(HERE/'Cargo.toml'),
         '--target-dir',str(target),'--','-C','link-arg=-Wl,--emit-relocs']
    with (run/f'build-{number}.log').open('w') as log:
        subprocess.run(cmd,cwd=ROOT,stdout=log,stderr=subprocess.STDOUT,check=True)
    binary=target/'release/probe'
    test=subprocess.check_output([str(binary)],text=True).strip()
    with binary.open('rb') as stream:
        elf=ELFFile(stream);sym=elf.get_section_by_name('.symtab').get_symbol_by_name('collect_rows')[0]
        a=sym['st_value'];size=sym['st_size'];section=elf.get_section(sym['st_shndx'])
        body=section.data()[a-section['sh_addr']:a-section['sh_addr']+size]
        assert size==len(original),(size,len(original))
        source_frame=unwind.Image(binary.read_bytes()).frame(a)
        assert unwind.differences(source_frame,target_frame)==['cfa']
        assert unwind.cause(source_frame,target_frame)=='padding'
        assert source_frame['cfa']==target_frame['cfa']+bytes(4)
        canonical_frame=dict(source_frame);canonical_frame['cfa']=unwind.trimmed(source_frame['cfa'])
        assert unwind.differences(canonical_frame,target_frame)==[]
        unwind_controls=0
        for field in ('cfa','cie','lsda'):
            for at in range(len(canonical_frame[field])):
                changed=dict(canonical_frame);data=bytearray(changed[field]);data[at]^=1;changed[field]=bytes(data)
                assert field in unwind.differences(changed,target_frame)
                unwind_controls+=1
        for field,value in [('range',717),('personality','wrong_personality'),('types',('unexpected',))]:
            changed=dict(canonical_frame);changed[field]=value
            assert field in unwind.differences(changed,target_frame);unwind_controls+=1
        sec=elf.get_section_by_name('.rela.text');symbols=elf.get_section(sec['sh_link'])
        placed=bytearray(body);relocs=[];mask=set()
        for r in sec.iter_relocations():
            if not a<=r['r_offset']<a+size:continue
            name=symbols.get_symbol(r['r_info_sym']).name
            key='handle_error' if name.endswith('7raw_vec12handle_error') else name
            assert key in bindings,name
            offset=r['r_offset']-a;kind=r['r_info_type'];assert kind in (4,9) and r['r_addend']==-4
            assert kind==(4 if key=='_Unwind_Resume' else 9)
            struct.pack_into('<i',placed,offset,bindings[key]-4-(BASE+offset))
            mask.update(range(offset,offset+4))
            relocs.append({'offset':offset,'type':kind,'addend':-4,'symbol':key,'binding':hex(bindings[key])})
        assert [r['offset'] for r in relocs]==[46,72,638,706,714]
        assert all(body[i]==original[i] for i in range(size) if i not in mask)
        assert bytes(placed)==original
        # Corruption controls do not use the image/body hashes.
        controls=0
        for offset in range(size):
            if offset in mask:continue
            bad=bytearray(placed);bad[offset]^=1
            assert bytes(bad)!=original;controls+=1
        for r in relocs:
            bad=bytearray(placed);offset=r['offset']
            struct.pack_into('<i',bad,offset,bindings[r['symbol']]+1-4-(BASE+offset))
            assert bytes(bad)!=original;controls+=1
        assert bytes(placed[:-1])!=original and bytes(placed)+b'\x00'!=original
        reports.append({'source_bytes':size,'target_bytes':len(original),'source_body_sha256':hashlib.sha256(body).hexdigest(),
                        'raw_equal_bytes':sum(x==y for x,y in zip(body,original)),
                        'placed_equal_bytes':sum(x==y for x,y in zip(placed,original)),
                        'placed_body_sha256':hashlib.sha256(placed).hexdigest(),
                        'relocations':relocs,'nonrelocation_byte_controls':controls-5,
                        'binding_controls':5,'extent_controls':2,'unwind_result':'four extra source DW_CFA_nop padding bytes; all other fields equal','unwind_controls':unwind_controls,'tests':test})
assert reports[0]==reports[1], 'fresh builds differ'
result={'rustc':version,'capstone':capstone.__version__,'target_sha256':m.PIN,'builds':reports,
        'dependency_policy':'Existing pinned repository vendor sources only; cargo offline locked, two jobs; no target execution.'}
if '--record' in sys.argv:
    (HERE/'offline.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
else:
    assert result==json.loads((HERE/'offline.json').read_text(encoding="utf-8"))
print(json.dumps(result,indent=2))
