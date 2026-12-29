#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
import bisect, hashlib, io, json, random, struct, subprocess, tempfile
from pathlib import Path
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
P = Path(__file__).resolve().parent
ROOT = P.parents[2]
TARGET = ROOT/'artifacts/node/115/hl-node'
VENDOR = ROOT/'src/node115-db/vendor/librocksdb-sys-0.11.0+8.1.1/rocksdb'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x619a120, 0x619a1fc

def sha(b): return hashlib.sha256(b).hexdigest()
def run(args, **kw):
    return subprocess.check_output([str(x) for x in args], **kw)
def extract(text, signature):
    start = text.index(signature); brace = text.index('{',start); depth = 1; i=brace+1
    while depth:
        depth += (text[i]=='{') - (text[i]=='}'); i+=1
    return text[start:i]+'\n'

def main():
    raw = TARGET.read_bytes(); assert sha(raw)==DIGEST
    elf = ELFFile(io.BytesIO(raw))
    def readva(start,end):
        for s in elf.iter_sections():
            a=s['sh_addr']
            if a<=start and end<=a+s['sh_size']: return s.data()[start-a:end-a]
        raise ValueError(hex(start))
    fdes = sorted((e['initial_location'],e['initial_location']+e['address_range'])
                  for e in elf.get_dwarf_info().EH_CFI_entries() if isinstance(e,FDE))
    assert (START,END) in fdes
    body = readva(START,END)
    assert sha(body)=='bac5b24dd214dd3941592dd85f283c6ca7620b4bf93adfb733437a93a5b07e5d'
    cs=Cs(CS_ARCH_X86,CS_MODE_64)
    ins=list(cs.disasm(body,START)); assert sum(i.size for i in ins)==len(body)
    assert [(i.address,i.op_str) for i in ins if i.mnemonic=='call']==[
        (0x619a191,'0x61bd4f0'),(0x619a1e3,'0x6199d00'),(0x619a1f7,'0x63f0d70')]
    text=elf.get_section_by_name('.text'); tb=text.data(); base=text['sh_addr']
    starts=[a for a,b in fdes]; xrefs=[]; cursor=0
    while True:
        pos=tb.find(b'\xe8',cursor)
        if pos<0 or pos+5>len(tb): break
        cursor=pos+1; site=base+pos
        if site+5+struct.unpack_from('<i',tb,pos+1)[0]!=START: continue
        j=bisect.bisect_right(starts,site)-1
        if j<0: continue
        a,b=fdes[j]
        if site<b and any(i.address==site and i.mnemonic=='call'
                         for i in cs.disasm(readva(a,b),a)):
            xrefs.append({'site':hex(site),'caller_start':hex(a),'caller_end':hex(b)})
    assert xrefs
    census=json.loads((ROOT/'research/work-items/RE-002-node115-vendor-census/census.json').read_text(encoding="utf-8"))
    rec=next(r for r in census['records'] if r['start']==START)
    assert rec['symbol']=='_ZN7rocksdb20PlainTableFileReader19ReadVarint32NonMmapEjPjS1_'
    pinned_sources = {
      'util/coding.cc': '25a35aa488ffcf04a1525c042ca5189b823892449e267d48fe20165262d96339',
      'util/coding.h': '333f1ce907c656ec52b194a8e28cf5456cb1c994bec94e181756f124b59f979d',
      'table/plain/plain_table_key_coding.cc': '025d883842369dc8d114b4a514d5499b8fa71b5d08f22d32d85c0d9112392089',
      'LICENSE.Apache': 'cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30'}
    for path, digest in pinned_sources.items():
        assert sha((VENDOR/path).read_bytes()) == digest, path
    source_packet=ROOT/'research/work-items/RE-002-node115-vendor-census'
    source_body=(source_packet/'bodies.bin').read_bytes()[rec['source_offset']:rec['source_offset']+len(body)]
    assert sha(source_body)==rec['source_body_sha256']
    masked_source, masked_target=bytearray(source_body),bytearray(body)
    for relocation in rec['relocations']:
        off,width=relocation['offset'],relocation['width']
        masked_source[off:off+width]=bytes(width)
        masked_target[off:off+width]=bytes(width)
    assert masked_source==masked_target
    coding=(VENDOR/'util/coding.cc').read_text(encoding="utf-8")
    header=(VENDOR/'util/coding.h').read_text(encoding="utf-8")
    plain=(VENDOR/'table/plain/plain_table_key_coding.cc').read_text(encoding="utf-8")
    reference=(P/'reference-prefix.cc').read_text(encoding="utf-8")+extract(coding,'const char* GetVarint32PtrFallback(')+extract(header,'inline const char* GetVarint32Ptr(')+extract(plain,'bool PlainTableFileReader::ReadVarint32NonMmap(')+(P/'reference-suffix.cc').read_text(encoding="utf-8")
    cases=[]
    # Named golden controls explicitly assert the caller output contract.
    named=[('empty',b'',True,0xdeadbeef,0),('zero',b'\0',True,0,1),
      ('max',bytes.fromhex('ffffffff0f'),True,0xffffffff,5),
      ('terminal-truncation',bytes.fromhex('808080807f'),True,0xf0000000,5),
      ('noncanonical',bytes.fromhex('8000'),True,0,2),
      ('unterminated',b'\x80',True,0xdeadbeef,0),
      ('sixth-byte',bytes.fromhex('808080808000'),True,0xdeadbeef,0)]
    expectations=[]
    for name,data,ok,value,count in named:
        cases.append(f'0 {len(data)} 0 0 3735928559 77 {data.hex() or "-"}')
        expectations.append(f'{int(ok)} {value} {count} {min(len(data),6)} 1')
    cases.append('0 1 0 1 3735928559 77 00'); expectations.append('0 3735928559 77 1 1')
    cases.append('0 1 1 1 3735928559 77 00'); expectations.append('1 0 1 999 0')
    rng=random.Random(11511358)
    samples=[bytes([b]) for b in range(256)]
    samples += [bytes([a,b]) for a in range(256) for b in range(256)]
    samples += [b'\x80'*n+bytes([b]) for n in range(2,7) for b in range(256)]
    samples += [rng.randbytes(rng.randrange(13)) for _ in range(2500)]
    for n,data in enumerate(samples):
        offset=n%4; prefix=b'\xaa'*offset; end=offset+len(data)
        buf=prefix+data+b'\x00\xff' # suffix must never extend declared end
        cases.append(f'{offset} {end} {n%2} {int(n%11==0)} {rng.getrandbits(32)} 77 {buf.hex()}')
    payload=('\n'.join(cases)+'\n').encode()
    with tempfile.TemporaryDirectory(prefix='.replay-',dir=P) as td:
        tmp=Path(td); (tmp/'reference.cc').write_text(reference, encoding="utf-8")
        run(['g++','-std=c++17','-O2',tmp/'reference.cc','-o',tmp/'reference'])
        flags=['--edition=2021','-C','opt-level=2','-C','panic=abort']
        run(['rustc',*flags,P/'candidate.rs','-o',tmp/'candidate'])
        run(['rustc',*flags,P/'candidate.rs','-o',tmp/'candidate2'])
        assert (tmp/'candidate').read_bytes()==(tmp/'candidate2').read_bytes()
        expected=run([tmp/'reference'],input=payload)
        assert expected.decode().splitlines()[:len(expectations)]==expectations
        actual=run([tmp/'candidate'],input=payload); assert actual==expected
        mutants=[('read-window','min(6)','min(5)'),
                 ('read-failure','if fail_read { return false; }','if fail_read { return true; }'),
                 ('decode-count','*consumed = 0;','*consumed = 77;'),
                 ('terminal-high-bits','if byte < 128 {','if byte < 128 && (i < 4 || byte < 16) {')]
        mutations=[]
        for name,old,new in mutants:
            source=(P/'candidate.rs').read_text(encoding="utf-8"); assert old in source
            (tmp/'mutant.rs').write_text(source.replace(old,new), encoding="utf-8")
            run(['rustc',*flags,tmp/'mutant.rs','-o',tmp/'mutant'])
            result=run([tmp/'mutant'],input=payload)
            differences=sum(a!=b for a,b in zip(expected.splitlines(),result.splitlines()))
            assert differences>0; mutations.append({'name':name,'different_rows':differences})
        ce=ELFFile(io.BytesIO((tmp/'candidate').read_bytes()))
        sym=ce.get_section_by_name('.symtab').get_symbol_by_name('plain_varint_read')[0]
        sec=ce.get_section(sym['st_shndx']); off=sym['st_value']-sec['sh_addr']
        cb=sec.data()[off:off+sym['st_size']]
        comparison={'target_bytes':len(body),'candidate_bytes':len(cb),'target_sha256':sha(body),
                    'candidate_sha256':sha(cb),'raw_equal':body==cb,'normalization':'none',
                    'abi_equal':False,'same_build_twice':True}
    report={'target_sha256':DIGEST,'start':hex(START),'end':hex(END),'fde_verified':True,
      'licensed_census_comparison':{'normalized_equal':True,'source_sha256':sha(source_body),
        'normalization_fields':rec['relocations'],'scope':'existing native ownership evidence, not Rust candidate'},
      'direct_call_xrefs':xrefs,'cases':len(cases),'cases_sha256':sha(payload),
      'oracle_output_sha256':sha(expected),'candidate_output_sha256':sha(actual),
      'golden_controls':expectations,'mutations':mutations,'comparison':comparison,
      'versions':{n:run(cmd).decode().splitlines()[0] for n,cmd in {
       'rustc':['rustc','--version'],'g++':['g++','--version'],'objdump':['objdump','--version']}.items()},
      'sources':{str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in [
        VENDOR/'util/coding.cc',VENDOR/'util/coding.h',VENDOR/'table/plain/plain_table_key_coding.cc',VENDOR/'LICENSE.Apache']}}
    print(json.dumps(report,indent=2))
if __name__=='__main__': main()
