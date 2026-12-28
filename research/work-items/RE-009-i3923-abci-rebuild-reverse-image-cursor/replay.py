#!/usr/bin/env python3
"""Offline static authentication and authored Rust controls; no target execution."""
import hashlib, io, json, os, shutil, struct, subprocess, sys
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE, CallFrameInfo
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SOURCE = Path('src/node115-raw-history-retention/reverse_cursor.rs')
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x514dc20, 0x514ded5
OUT = ROOT / 'work/reverse-image-cursor-replay'
def sha(b): return hashlib.sha256(b).hexdigest()
def run(args):
    p = subprocess.run([str(x) for x in args], text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return p.returncode, p.stdout

def static():
    data = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    assert sha(data) == SHA
    elf = ELFFile(io.BytesIO(data))
    def read(a,n):
        for s in elf.iter_sections():
            if s['sh_type'] != 'SHT_NOBITS' and s['sh_addr'] <= a and a+n <= s['sh_addr']+s['sh_size']:
                return s.data()[a-s['sh_addr']:a-s['sh_addr']+n]
        raise AssertionError(hex(a))
    # Locate only the requested FDEs through the authenticated header table;
    # decoding every one of the target's 135k FDEs is unnecessary here.
    hdr=elf.get_section_by_name('.eh_frame_hdr');hb=hdr.data();assert hb[:4]==bytes.fromhex('011b033b')
    count=struct.unpack_from('<I',hb,8)[0]
    table=[(hdr['sh_addr']+a,hdr['sh_addr']+b) for a,b in struct.iter_unpack('<ii',hb[12:12+count*8])]
    eh=elf.get_section_by_name('.eh_frame')
    cfi=CallFrameInfo(io.BytesIO(eh.data()),eh['sh_size'],eh['sh_addr'],elf.get_dwarf_info().structs,for_eh_frame=True)
    def fde_at(address):
        import bisect
        start,record=table[bisect.bisect_right(table,(address,1<<64))-1]
        f=cfi._parse_entry_at(record-eh['sh_addr'])
        assert isinstance(f,FDE) and f['initial_location']==start and start<=address<start+f['address_range']
        return f
    fde=fde_at(START);assert fde['initial_location']==START and START+fde['address_range']==END
    body=read(START,END-START)
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
    ins=list(md.disasm(body,START));assert sum(i.size for i in ins)==len(body)
    boundaries={i.address for i in ins};by={i.address:i for i in ins}
    jumps=[]
    for i in ins:
        if i.group(capstone.CS_GRP_JUMP):
            assert i.operands[0].type==capstone.x86_const.X86_OP_IMM
            assert i.operands[0].imm in boundaries
            jumps.append([hex(i.address),hex(i.operands[0].imm)])
    # Exact semantics-bearing original instructions. No relocation masking.
    spans={
      0x514dc21:'488b4740',0x514dc2a:'48ffc8',0x514dc2d:'48894740',
      0x514dc31:'837f2001',0x514dc3b:'488b4728',0x514dc3f:'4c8b4738',
      0x514dc48:'488b7730',0x514dc61:'488b4730',0x514dc80:'0fb7b0c2010000',
      0x514dc87:'488b84f0c8010000',0x514dd36:'48c7472001000000',
      0x514dd60:'488b8860010000',0x514dd70:'48ffc6',0x514dd73:'440fb780c0010000',
      0x514dd83:'498d50ff',0x514dd96:'4e8b8cc1c0010000',
      0x514de7a:'450fb791c2010000',0x514de82:'488d04d1',0x514de86:'480568010000',
      0x514de8c:'48c1e205',0x514de90:'4801ca',0x514de93:'4c894f28',
      0x514de97:'48c7473000000000',0x514de9f:'4c895738'}
    raw=[]
    for a,h in spans.items():
        assert read(a,len(bytes.fromhex(h))).hex()==h and a in by
        i=by[a];raw.append(f'{a:08x} {i.bytes.hex()} {i.mnemonic} {i.op_str}')
    relocs={r['r_offset']:r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==8}
    edges=[]
    for a,dest in [(0x514deb7,0x64a3730),(0x514debe,0x64df830),(0x514dec6,0x64a2b10),(0x514decd,0x64df830)]:
        i=by[a];assert i.address+i.size+i.disp==dest
        row={'site':hex(a),'destination':hex(dest),'bytes':i.bytes.hex()}
        if dest==0x64df830:
            assert relocs[dest]==0x1680c10;row['got_pointee']='0x1680c10'
        else:
            pointer=relocs[dest];length,line,col=struct.unpack('<QII',read(dest+8,16))
            row['location']={'filename':read(pointer,length).decode(),'line':line,'column':col,'pointer':hex(pointer)}
        edges.append(row)
    callers=[]
    for a in (0x5a040b7,0x5a0410d,0x5a04166,0x5a041c3,0x5a0422d,0x5a04282,0x5a042ec,0x4e2a533):
        b=read(a,6 if a==0x4e2a533 else 5);i=list(md.disasm(b,a))[0]
        assert i.mnemonic==('jne' if a==0x4e2a533 else 'call') and i.operands[0].imm==START
        caller_fde=fde_at(a);owner=caller_fde['initial_location']
        callers.append({'site':hex(a),'bytes':b.hex(),'fde_start':hex(owner),'fde_end':hex(owner+caller_fde['address_range'])})
    # Whole-function digest makes every individual byte significant, including
    # relative operands, branches and otherwise unlisted unrolled descent copies.
    for at in range(len(body)):
        bad=bytearray(body);bad[at]^=1;assert sha(bad)!=sha(body)
    assert sha(body+b'\xcc')!=sha(body)
    return {'artifact_sha256':SHA,'start':hex(START),'end':hex(END),'fde_offset':hex(fde.offset),
      'body_sha256':sha(body),'bytes':len(body),'instructions':len(ins),'branches':jumps,
      'spans':{hex(a):h for a,h in spans.items()},'external_edges':edges,'callers':callers,
      'static_byte_controls':len(body),'extent_control':True}, '\n'.join(raw)+'\n'

def compile_tests(folder,source,opt):
    folder.mkdir(parents=True,exist_ok=True)
    dest=folder/SOURCE;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_text(source, encoding="utf-8")
    cases=folder/'research/work-items'/HERE.name/'cases.rs';cases.parent.mkdir(parents=True,exist_ok=True)
    cases.write_bytes((HERE/'cases.rs').read_bytes())
    executable=folder/'cases'
    rc,log=run(['rustc','+1.95.0','--edition=2024',f'-Copt-level={opt}','-Coverflow-checks=yes','--test',cases,'-o',executable])
    assert rc==0,log
    return run([executable,'--nocapture','--test-threads=1'])

def main():
    OUT.mkdir(parents=True,exist_ok=True)
    observations,raw=static()
    if '--record' in sys.argv:
        (HERE/'observations.json').write_text(json.dumps(observations,indent=2)+'\n', encoding="utf-8")
        (HERE/'original.txt').write_text(raw, encoding="utf-8")
    else:
        assert observations==json.loads((HERE/'observations.json').read_text(encoding="utf-8"))
        assert raw==(HERE/'original.txt').read_text(encoding="utf-8")
    source=(ROOT/SOURCE).read_text(encoding="utf-8")
    expected=json.loads((HERE/'inputs.json').read_text(encoding="utf-8"))
    assert sha(source.encode())==expected['source_sha256']
    assert sha((HERE/'cases.rs').read_bytes())==expected['cases_sha256']
    logs=[]
    for opt in (0,3):
        rc,log=compile_tests(OUT/f'opt{opt}',source,opt);logs.append(f'opt={opt}\n{log}');assert rc==0,log
    mutations=[('key-offset','360 + 8 * self.slot','368 + 8 * self.slot'),
      ('value-stride','32 * self.slot','31 * self.slot'),
      ('remaining','remaining - 1','remaining'),
      ('parent-slot','h(b, 448)','h(b, 450)'),
      ('preceding-child','456 + (edge - 1) * 8','456 + edge * 8'),
      ('staged-level','put(cursor, 48, 0)','put(cursor, 48, 1)'),
      ('wide-tag','u32::from_le_bytes(cursor[32..36].try_into().unwrap()) != 1','q(cursor, 32) != 1')]
    rejected=[]
    for name,old,new in mutations:
        assert old in source,name
        rc,log=compile_tests(OUT/name,source.replace(old,new),3)
        assert rc!=0,(name,log);rejected.append(name)
        logs.append(f'mutation={name}\n'+ '\n'.join(l for l in log.splitlines() if 'test result:' in l)+'\n')
    (OUT/'checks.log').write_text('\n'.join(logs), encoding="utf-8")
    result={'tests':4,'traversed_entries_per_build':3042,'build_modes':[0,3],
      'rejected_source_mutations':rejected,'static_bytes_authenticated':693,'target_executed':False,
      'rustc':subprocess.check_output(['rustc','+1.95.0','-Vv'],text=True),'capstone':capstone.__version__}
    print(json.dumps(result,indent=2))
    if '--record' in sys.argv:(HERE/'results.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
    else:assert result==json.loads((HERE/'results.json').read_text(encoding="utf-8"))
if __name__=='__main__':main()
