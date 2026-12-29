#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Static #115 table closure; executes only the independently authored Rust tests."""
import bisect, copy, hashlib, io, json, re, struct, subprocess, sys, tempfile
from pathlib import Path
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

PACKET = Path(__file__).resolve().parent
ROOT = next(p for p in PACKET.parents if (p/'artifacts/node/115/hl-node').is_file())
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PAIRS = [(0x6427fc8,0x29b06f0),(0x6470278,0x4468000),(0x64ac810,0x5942750)]
TEXT = b'struct VoteEthFinalizedValidatorSetUpdateAction'
MD = Cs(CS_ARCH_X86,CS_MODE_64)

def sha(b): return hashlib.sha256(b).hexdigest()
def check(v):
    if not v: raise AssertionError('comparison rejected')
def run(args):
    return subprocess.check_output(args, stderr=subprocess.STDOUT, text=True)
def rels(e, index):
    result=[]
    for sec in e.iter_sections():
        if sec['sh_type']=='SHT_RELA' and sec['sh_info']==index:
            syms=e.get_section(sec['sh_link'])
            for r in sec.iter_relocations():
                s=syms.get_symbol(r['r_info_sym'])
                result.append((r,s))
    return result

def build(directory):
    run(['rustc','+1.95.0','--edition','2021','--crate-name','finalized_probe',
         '--crate-type','staticlib','-C','opt-level=3','-C','panic=abort',
         '-C','lto=thin','-C','codegen-units=1','-C','save-temps',
         '--remap-path-prefix',str(PACKET)+'=packet','--out-dir',str(directory),str(PACKET/'probe.rs')])
    candidates=[]
    for p in directory.glob('*.o'):
        with p.open('rb') as f:
            e=ELFFile(f); sym=e.get_section_by_name('.symtab')
            if sym is None: continue
            roots=sym.get_symbol_by_name('EXPECTATION') or []
            if not roots: continue
            root=roots[0]; check(root['st_size']==16)
            rr=rels(e,root['st_shndx']);check(len(rr)==1)
            r,ts=rr[0];check((r['r_offset'],r['r_info_type'],r['r_addend'])==(8,1,0))
            table=e.get_section(ts['st_shndx']); check(ts['st_value']==0 and table['sh_size']==32)
            tr=rels(e,ts['st_shndx']);check(len(tr)==1)
            r,ms=tr[0];check((r['r_offset'],r['r_info_type'],r['r_addend'])==(24,1,0))
            funcs=[s for s in sym.iter_symbols() if s['st_info']['type']=='STT_FUNC' and s['st_shndx']==ms['st_shndx'] and s['st_value']==ms['st_value']]
            check(len(funcs)==1);ms=funcs[0]
            check(ms['st_size']==25)
            method=e.get_section(ms['st_shndx']);check(ms['st_value']==0 and method['sh_size']==25)
            mr=rels(e,ms['st_shndx']); check(len(mr)==1)
            r,ls=mr[0];check((r['r_offset'],r['r_info_type'],r['r_addend'])==(14,2,-4))
            literal=e.get_section(ls['st_shndx']);check(ls['st_value']==0 and literal.data()==TEXT)
            candidates.append({'table':table.data().hex(),'table_alignment':table['sh_addralign'],
                'method':method.data().hex(),'literal':literal.data().hex(),
                'table_relocation':[24,1,0],'method_relocation':[14,2,-4],
                'method_symbol':ms.name,'object_sha256':sha(p.read_bytes())})
    check(len(candidates)==1)
    return candidates[0]

def inspect_target():
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes();check(sha(data)==DIGEST)
    e=ELFFile(io.BytesIO(data))
    def region(va,n,name):
        sec=e.get_section_by_name(name);offset=va-sec['sh_addr']
        check(0<=offset and offset+n<=sec['sh_size'])
        return sec.data()[offset:offset+n],sec['sh_offset']+offset
    relsec=e.get_section_by_name('.rela.dyn')
    allrels=[(r['r_offset'],r['r_info_type'],r['r_info_sym'],r['r_addend']) for r in relsec.iter_relocations()]
    check(sorted((a-24,d) for a,t,s,d in allrels if d in {m for _,m in PAIRS})==PAIRS)
    # Real FDEs, not unwind-index windows or next-address approximations.
    fdes={f['initial_location']:(f['address_range'],f.offset) for f in e.get_dwarf_info().EH_CFI_entries() if isinstance(f,FDE)}
    starts=sorted(fdes)
    textsec=e.get_section_by_name('.text'); code=textsec.data();base=textsec['sh_addr']
    # Census of this complete instruction form, including alternative literal prefixes.
    shape = rb'\x48\x8b\x3e\x48\x8b\x46\x08\x48\x8b\x40\x18\x48\x8d\x35....\xba\x2f\x00\x00\x00\xff\xe0'
    family=[]
    for match in re.finditer(shape,code,re.DOTALL):
        va=base+match.start()
        literal=va+18+struct.unpack_from('<i',code,match.start()+14)[0]
        if literal in [0x5e8d98,0x7b19a3,0x7d21de,0x934db3]:family.append(va)
    check(family==[m for _,m in PAIRS])
    refs={a:[] for a,_ in PAIRS}
    for match in re.finditer(rb'[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]',code):
        pos=match.start()
        if pos+7>len(code):continue
        dest=base+pos+7+struct.unpack_from('<i',code,pos+3)[0]
        if dest not in refs:continue
        va=base+pos; k=bisect.bisect_right(starts,va)-1;start=starts[k];size,_=fdes[start]
        check(start<=va<start+size)
        # Decode from the real FDE start to prove the LEA is an instruction boundary.
        ins=list(MD.disasm(code[start-base:start-base+size],start))
        matches=[i for i in ins if i.address==va and i.size==7 and i.mnemonic=='lea']
        check(len(matches)==1)
        refs[dest].append({'va':va,'bytes':matches[0].bytes.hex(),'instruction':matches[0].mnemonic+' '+matches[0].op_str,
                           'containing_fde':[start,start+size]})
    rows=[]
    for table,method in PAIRS:
        tb,to=region(table,32,'.data.rel.ro'); mb,mo=region(method,25,'.text')
        check(fdes[method][0]==25)
        check(mb[11:14]==b'\x48\x8d\x35')
        lit=method+18+struct.unpack_from('<i',mb,14)[0]
        ro=e.get_section_by_name('.rodata')
        literal_candidates=[ro['sh_addr']+m.start() for m in re.finditer(re.escape(TEXT),ro.data())]
        check(literal_candidates==[0x5e8d98,0x7b19a3,0x7d21de,0x934db3])
        check(lit==0x7d21de)
        lb,lo=region(lit,47,'.rodata')
        check(refs[table])
        rows.append({'table_va':table,'table_file_offset':to,'table':tb.hex(),
             'dynamic_relocations':[list(r) for r in allrels if table<=r[0]<table+32],
             'method_va':method,'method_file_offset':mo,'method':mb.hex(),
             'fde':[method,method+25,fdes[method][1]],
             'literal_va':lit,'literal_file_offset':lo,'literal':lb.hex(),
             'literal_occurrences':literal_candidates,
             'disassembly':[[i.address,i.bytes.hex(),i.mnemonic+' '+i.op_str] for i in MD.disasm(mb,method)],
             'table_xrefs':refs[table]})
    return rows

def compare(row,built):
    t=row['table_va'];m=row['method_va'];l=row['literal_va']
    check((t,m) in PAIRS)
    check(row['table']==built['table'] and len(bytes.fromhex(row['table']))==32)
    check(struct.unpack('<4Q',bytes.fromhex(row['table']))==(0,0,1,0))
    check(built['table_alignment']==8 and t%8==0)
    check(row['dynamic_relocations']==[[t+24,8,0,m]])
    check(row['fde'][:2]==[m,m+25])
    check(row['literal']==built['literal'] and bytes.fromhex(row['literal'])==TEXT)
    # Place the compiler's PC32 relocation, without masks or target-byte copying.
    method=bytearray.fromhex(built['method']);struct.pack_into('<i',method,14,l-4-(m+14))
    check(method.hex()==row['method'])
    # Compare complete relocated objects too: source R_X86_64_64 versus target RELATIVE.
    source=bytearray.fromhex(built['table']);struct.pack_into('<Q',source,24,m)
    target=bytearray.fromhex(row['table']);struct.pack_into('<Q',target,24,row['dynamic_relocations'][0][3])
    check(source==target)
    return {'placed_method':method.hex(),'resolved_table':source.hex()}

def controls(rows,built):
    count=0
    def reject(r):
        nonlocal count
        try:compare(r,built)
        except (AssertionError,ValueError,struct.error):count+=1
        else:raise AssertionError('negative control accepted')
    for row in rows:
        compare(row,built)
        for key in ['table','method','literal']:
            raw=bytes.fromhex(row[key])
            for i in range(len(raw)):
                r=copy.deepcopy(row);b=bytearray(raw);b[i]^=1;r[key]=b.hex();reject(r)
            r=copy.deepcopy(row);r[key]=raw[:-1].hex();reject(r)
            r=copy.deepcopy(row);r[key]=(raw+b'\x00').hex();reject(r)
        for i in range(4):
            r=copy.deepcopy(row);r['dynamic_relocations'][0][i]+=1;reject(r)
        r=copy.deepcopy(row);r['dynamic_relocations']*=2;reject(r)
        for i in [0,1]:
            r=copy.deepcopy(row);r['fde'][i]+=1;reject(r)
        r=copy.deepcopy(row);r['literal_va']+=1;reject(r)
        for other in row['literal_occurrences']:
            if other!=row['literal_va']:
                r=copy.deepcopy(row);r['literal_va']=other;reject(r)
    return count

def main():
    check('--record' in sys.argv or len(sys.argv)==1)
    scratch=PACKET/'.scratch';scratch.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=scratch) as td:
        td=Path(td);a=td/'a';b=td/'b';a.mkdir();b.mkdir()
        first=build(a);second=build(b);check(first==second)
        test=td/'tests'
        run(['rustc','+1.95.0','--edition','2021','--test',str(PACKET/'probe.rs'),'-o',str(test)])
        testlog=run([str(test)]);print(testlog.strip())
    rows=inspect_target();placed=[compare(r,first) for r in rows]
    prior=json.loads((PACKET/'prior-records.json').read_text(encoding="utf-8"))['records']
    check(len(prior)==len(rows))
    for row, old in zip(rows,prior):
        check(old['start']==row['method_va'] and old['end']==row['method_va']+25)
        check(old['target_body_sha256']==sha(bytes.fromhex(row['method'])))
    result={'artifact_sha256':DIGEST,'compiler':run(['rustc','+1.95.0','--version']).strip(),
            'build':first,'rows':rows,'comparisons':placed,'negative_controls':controls(rows,first),
            'fresh_builds_equal':True,'no_target_execution':True}
    record=PACKET/'observations.json'
    if '--record' in sys.argv:record.write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
    else:check(result==json.loads(record.read_text(encoding="utf-8")))
    print(json.dumps({'complete_vtables':len(rows),'method_copies_rechecked':len(rows),
        'corruption_controls_rejected':result['negative_controls'],'fresh_builds_equal':True}))
if __name__=='__main__':main()
