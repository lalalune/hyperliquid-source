#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Static target comparison; executes only independently compiled offline tests."""
import hashlib, io, json, pathlib, struct, subprocess, tempfile
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
P = pathlib.Path(__file__).resolve().parent
ROOT = P.parents[2]
TARGET = ROOT / 'artifacts/node/115/hl-node'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
CODE, TABLE, SIZE, COUNT = 0x158cc00, 0x467ea0, 258, 22
NAMES = 'Bool U8 U16 U32 U64 I8 I16 I32 I64 F32 F64 Char String Str ByteBuf Bytes None Some Unit Newtype Seq Map'.split()
def run(*args):
    return subprocess.check_output([str(a) for a in args], stderr=subprocess.STDOUT, text=True)
def read_va(e, va, size):
    for s in e.iter_sections():
        if s['sh_type'] != 'SHT_NOBITS' and s['sh_addr'] <= va and va+size <= s['sh_addr']+s['sh_size']:
            return s.data()[va-s['sh_addr']:va-s['sh_addr']+size]
    raise AssertionError('unmapped extent')
def same(a,b):
    return len(a)==len(b) and a==b

def main():
    raw=TARGET.read_bytes(); assert hashlib.sha256(raw).hexdigest()==DIGEST
    target=ELFFile(io.BytesIO(raw))
    text=read_va(target,CODE,SIZE); table=read_va(target,TABLE,4*COUNT)
    fdes=[(x['initial_location'],x['address_range']) for x in target.get_dwarf_info().EH_CFI_entries() if isinstance(x,FDE) and x['initial_location']==CODE]
    assert fdes==[(CODE,SIZE)], fdes
    with tempfile.TemporaryDirectory(prefix='.replay-',dir=P) as td:
        tmp=pathlib.Path(td)
        script=tmp/'layout.ld'
        script.write_text('SECTIONS { .text 0x158cc00 : { *(.text.*8dispatch17*) } .rodata 0x467ea0 : { *(.rodata.*8dispatch17*) } /DISCARD/ : { *(.text) *(.text.invoke) *(.eh_frame) } }', encoding="utf-8")
        compiled=[]
        for n in range(2):
            obj=tmp/f'{n}.o'; elf=tmp/f'{n}.elf'
            run('rustc','+1.95.0','--crate-name','dispatch','--crate-type','lib','--emit=obj','-C','opt-level=3','-C','panic=abort',P/'dispatch.rs','-o',obj)
            run('ld','-T',script,'-o',elf,obj)
            e=ELFFile(io.BytesIO(elf.read_bytes()))
            c=e.get_section_by_name('.text').data(); t=e.get_section_by_name('.rodata').data()
            assert same(c,text), ('text mismatch',len(c))
            assert same(t,table), ('table mismatch',len(t))
            compiled.append((c,t))
        assert compiled[0]==compiled[1]
        run('rustc','+1.95.0','--test','-C','opt-level=3',P/'dispatch.rs','-o',tmp/'tests')
        tests=run(tmp/'tests');print(tests)
        controls=0
        for expected in (text,table):
            for i in range(len(expected)):
                changed=bytearray(expected); changed[i]^=1
                assert not same(changed,expected);controls+=1
            assert not same(expected[:-1],expected)
            assert not same(expected+b'\0',expected)
        swapped=table[4:8]+table[:4]+table[8:]
        assert not same(swapped,table)
        # Semantic negative control: rebuild with incorrect sign extension.
        bad=tmp/'bad.rs';bad.write_text((P/'dispatch.rs').read_text(encoding="utf-8").replace('Content::I8(v) => Unexpected::Signed((*v).into())','Content::I8(v) => Unexpected::Signed(*v as u8 as i64)'), encoding="utf-8")
        run('rustc','+1.95.0','--test','-C','opt-level=3',bad,'-o',tmp/'badtests')
        result=subprocess.run([str(tmp/'badtests')],capture_output=True,text=True)
        assert result.returncode != 0 and 'all_tags_and_layouts ... FAILED' in result.stdout
        print('wrong-sign-extension control rejected')
        entries=[]
        for i,(off,) in enumerate(struct.iter_unpack('<i',table)):
            dest=TABLE+off; assert CODE<=dest<CODE+SIZE
            entries.append({'tag':i,'variant':NAMES[i],'entry_va':hex(TABLE+4*i),'signed_offset':off,'destination':hex(dest),'body_offset':dest-CODE})
        report={'target_sha256':DIGEST,'function_va':hex(CODE),'function_size':SIZE,'table_va':hex(TABLE),'table_size':len(table),'fde':fdes,'code_sha256':hashlib.sha256(text).hexdigest(),'table_sha256':hashlib.sha256(table).hexdigest(),'comparison':'exact linked bytes, no masks','two_builds_equal':True,'byte_mutations_rejected':controls,'extent_controls_rejected':4,'swapped_entries_rejected':True,'wrong_sign_extension_rejected':True,'entries':entries,'rustc':run('rustc','+1.95.0','--version').strip(),'ld':run('ld','--version').splitlines()[0]}
        print(json.dumps(report,indent=2))
if __name__=='__main__': main()
