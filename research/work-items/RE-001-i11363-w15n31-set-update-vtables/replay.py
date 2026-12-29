#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Static ELF comparison; only freshly compiled independent tests are executed."""
from pathlib import Path
import hashlib, io, json, struct, subprocess, tempfile, re, bisect
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
P=Path(__file__).resolve().parent
ROOT=P.parents[2]
DIGEST='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
LABEL=b'struct SignValidatorSetUpdateAction'
METHODS=[0x29b06b0,0x4464ab0,0x5942170]
TABLES=[0x6427b08,0x646fc58,0x64ac850]
FLAGS=['--edition=2021','-C','opt-level=3','-C','lto=thin','-C','codegen-units=1']
def check(ok,msg):
    if not ok: raise ValueError(msg)
def sha(b): return hashlib.sha256(b).hexdigest()
def elf(data): return ELFFile(io.BytesIO(data))
def read(e,va,n):
    for s in e.iter_sections():
        if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=va and va+n<=s['sh_addr']+s['sh_size']:
            off=s['sh_offset']+va-s['sh_addr'];e.stream.seek(off);return e.stream.read(n)
    raise ValueError('file-backed VA range')
def rels(e):
    return [(r['r_offset'],r['r_info_type'],r['r_info_sym'],r['r_addend']) for r in e.get_section_by_name('.rela.dyn').iter_relocations()]
def fdes(e): return {f['initial_location']:f['address_range'] for f in e.get_dwarf_info().EH_CFI_entries() if isinstance(f,FDE)}
def method(e,va,n):
    check(n==25,'complete method extent')
    b=read(e,va,n)
    check(b[:14]==bytes.fromhex('488b3e488b4608488b4018488d35') and b[18:]==b'\xba'+struct.pack('<I',len(LABEL))+b'\xff\xe0','formatter instructions')
    literal=va+18+struct.unpack_from('<i',b,14)[0]
    check(read(e,literal,len(LABEL))==LABEL,'literal binding')
    return b,literal

def validate_table(raw,rows,method_va):
    check(raw==struct.pack('<4Q',0,0,1,0),'complete raw vtable')
    check(rows==[(24,8,0,method_va)],'complete vtable relocation binding')
def reject(fn):
    try: fn()
    except ValueError: return 1
    raise ValueError('negative control accepted')

def main():
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    check(sha(data)==DIGEST,'target digest')
    target=elf(data); fs=fdes(target); rr=rels(target)
    seeds=json.loads((P/'focused-records.json').read_text(encoding="utf-8"))
    check([r['start'] for r in seeds]==METHODS,'focused address identity')
    md=Cs(CS_ARCH_X86,CS_MODE_64)
    methods=[]
    for record in seeds:
        va=record['start']; b,lit=method(target,va,fs.get(va))
        check(record['end']==va+25 and sha(b)==record['target_body_sha256'],'focused record hash and extent')
        methods.append(dict(va=hex(va),raw=b.hex(),literal_va=hex(lit),fde_size=fs[va],
            instructions=[f'{i.address:x}: {i.mnemonic} {i.op_str}' for i in md.disasm(b,va)]))
    # Exhaustive code-shape scan proves this is every copy of this literal-only formatter.
    tx=target.get_section_by_name('.text'); code=tx.data(); base=tx['sh_addr']
    copies=[]
    for m in re.finditer(bytes.fromhex('488b3e488b4608488b4018488d35'),code):
        va=base+m.start()
        try: method(target,va,fs.get(va))
        except ValueError: continue
        copies.append(va)
    check(copies==METHODS,'complete literal formatter copy family')
    tables=[]; dr=target.get_section_by_name('.data.rel.ro')
    for addr,kind,sym,addend in rr:
        if addend not in METHODS: continue
        va=addr-24
        check(dr['sh_addr']<=va and va+32<=dr['sh_addr']+dr['sh_size'] and va%8==0,'table section/alignment')
        rows=[(a-va,k,s,d) for a,k,s,d in rr if va<=a<va+32]
        raw=read(target,va,32);validate_table(raw,rows,addend)
        tables.append(dict(va=hex(va),file_offset=hex(dr['sh_offset']+va-dr['sh_addr']),raw=raw.hex(),relocations=rows,method_va=addend,xrefs=[]))
    check([int(t['va'],16) for t in tables]==TABLES,'whole table family')
    starts=sorted(fs); cache={}
    for m in re.finditer(rb'[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]',code):
        off=m.start();va=base+off; dest=va+7+struct.unpack_from('<i',code,off+3)[0]
        if dest not in TABLES:continue
        idx=bisect.bisect_right(starts,va)-1
        if idx<0:continue
        start=starts[idx]
        if va>=start+fs[start]:continue
        if start not in cache:cache[start]={i.address for i in md.disasm(read(target,start,fs[start]),start)}
        if va in cache[start]:tables[TABLES.index(dest)]['xrefs'].append(dict(va=hex(va),fde=hex(start),raw=code[off:off+7].hex()))
    check(all(t['xrefs'] for t in tables),'instruction-boundary table xrefs')
    with tempfile.TemporaryDirectory(prefix='.build-',dir=P) as tmp:
        tmp=Path(tmp);(tmp/'visitor.rs').write_bytes((P/'visitor.rs').read_bytes())
        for name in ['one','two']:
            subprocess.run(['rustc','+1.95.0',*FLAGS,'visitor.rs','-o',name],cwd=tmp,check=True)
        built_data=(tmp/'one').read_bytes();check(built_data==(tmp/'two').read_bytes(),'two-build identity')
        built=elf(built_data)
        symbols=[s for s in built.get_section_by_name('.symtab').iter_symbols() if '9expecting' in s.name and 'SetUpdate' in s.name]
        check(len(symbols)==1,'fresh method symbol identity')
        s=symbols[0]; bva=s['st_value'];body,lit=method(built,bva,s['st_size'])
        check(fdes(built).get(bva)==25,'fresh complete FDE')
        br=rels(built); slots=[r for r in br if r[3]==bva]
        check(len(slots)==1,'fresh complete vtable family')
        tableva=slots[0][0]-24; raw=read(built,tableva,32)
        check(raw==struct.pack('<4Q',0,0,1,0),'fresh linked vtable words')
        check([(a-tableva,k,s,d) for a,k,s,d in br if tableva<=a<tableva+32]==[(24,8,0,bva)],'fresh linked relocation')
        check(tableva%8==0,'fresh table alignment')
        for t,m in zip(tables,methods):
            original=bytes.fromhex(m['raw'])
            # Exactly one PC-relative string displacement differs; validate both referents above.
            check(original[:14]+original[18:]==body[:14]+body[18:],'complete formatter normalized comparison')
            target_resolved=bytes.fromhex(t['raw'])[:24]+struct.pack('<Q',t['method_va'])
            rebuilt_bound=raw[:24]+struct.pack('<Q',t['method_va'])
            check(target_resolved==rebuilt_bound,'complete resolved table comparison')
            t['resolved']=target_resolved.hex()
        built_record=dict(method_symbol=s.name,method_va=hex(bva),method_raw=body.hex(),literal_va=hex(lit),table_va=hex(tableva),table_raw=raw.hex(),relocation=slots[0],elf_sha256=sha(built_data))
        subprocess.run(['rustc','+1.95.0','--edition=2021','--test','visitor.rs','-o','tests'],cwd=tmp,check=True)
        testlog=subprocess.check_output([str(tmp/'tests'),'--test-threads=1'],text=True)
        testlog=re.sub(r'finished in [0-9.]+s','finished in <elapsed>s',testlog)
    controls=0
    for t in tables:
        raw=bytes.fromhex(t['raw']);rows=t['relocations']; mv=t['method_va']
        for i in range(32):
            bad=bytearray(raw);bad[i]^=1
            controls+=reject(lambda:validate_table(bytes(bad),rows,mv))
        for n in [0,8,16,24,31,33]:
            controls+=reject(lambda:validate_table((raw+b'\0')[:n],rows,mv))
        for bad in [[],rows*2,[(16,8,0,mv)],[(24,1,0,mv)],[(24,8,1,mv)],[(24,8,0,mv+1)],[(24,8,0,next(v for v in METHODS if v!=mv))]]:
            controls+=reject(lambda:validate_table(raw,bad,mv))
    # Corrupt the actual target ELF in memory: body, literal, FDE-boundary controls.
    for m in methods:
        va=int(m['va'],16);lit=int(m['literal_va'],16)
        for at in list(range(25))+[lit-va]:
            changed=bytearray(data);sec=next(s for s in target.iter_sections() if s['sh_addr']<=va+at<s['sh_addr']+s['sh_size'])
            changed[sec['sh_offset']+va+at-sec['sh_addr']]^=1
            controls+=reject(lambda:method(elf(changed),va,25))
        for n in [0,24,26]:controls+=reject(lambda:method(target,va,n))
    report=dict(target_sha256=DIGEST,source_sha256=sha((P/'visitor.rs').read_bytes()),focused_records_sha256=sha((P/'focused-records.json').read_bytes()),
        tools={name:subprocess.check_output(cmd,text=True).strip() for name,cmd in [('rustc',['rustc','+1.95.0','--version']),('objdump',['objdump','--version'])]},
        flags=FLAGS,methods=methods,tables=tables,built=built_record,rust_tests=testlog,
        results=dict(tables=3,complete_resolved_equal=True,linked_raw_equal=True,formatter_normalized_equal=True,formatter_raw_equal=False,controls_rejected=controls,two_build_equal=True))
    rendered=json.dumps(report,indent=2,sort_keys=True)+'\n';out=P/'observations.json'
    if out.exists():check(out.read_text(encoding="utf-8")==rendered,'stored observations/path drift')
    else:out.write_text(rendered, encoding="utf-8")
    print(json.dumps(report['results'],indent=2)); print(testlog)
if __name__=='__main__':main()
