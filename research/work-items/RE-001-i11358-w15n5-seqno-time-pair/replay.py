#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Static #115 identity checks and offline source-only decoder differential."""
from pathlib import Path
import hashlib, io, json, random, subprocess, tempfile
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

P = Path(__file__).resolve().parent
ROOT = P.parents[2]
SOURCE_PREFIX = Path('src/node115-db/vendor/librocksdb-sys-0.11.0+8.1.1/rocksdb')
V = P / 'upstream'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
def require(ok, message):
    if not ok: raise ValueError(message)
def digest(data): return hashlib.sha256(data).hexdigest()
def run(args, **kw):
    return subprocess.check_output(list(map(str,args)), **kw)
def body(path, symbol):
    with path.open('rb') as f:
        elf=ELFFile(f)
        matches=elf.get_section_by_name('.symtab').get_symbol_by_name(symbol)
        require(matches and len(matches)==1, 'missing/ambiguous symbol '+symbol)
        s=matches[0]; sec=elf.get_section(s['st_shndx'])
        off=s['st_value']-sec['sh_addr']
        raw=sec.data()[off:off+s['st_size']]
        return raw

def verify_target(data, target):
    require(digest(data)==SHA, 'target digest')
    for row in target['functions']:
        raw=data[row['file_offset']:row['file_offset']+row['end']-row['start']]
        require(digest(raw)==row['sha256'], 'target body')
        require(raw==bytes.fromhex((P/row['hex']).read_text(encoding="utf-8")), 'frozen body')
        fde=bytes.fromhex(row['fde_hex']); off=row['fde_file_offset']
        require(data[off:off+len(fde)]==fde,'frozen FDE')
    for row in target['literals']:
        raw=bytes.fromhex(row['hex'])
        require(data[row['file_offset']:row['file_offset']+len(raw)]==raw, 'literal')

def enc(n):
    out=bytearray()
    while n>=128: out.append((n&127)|128); n>>=7
    out.append(n); return bytes(out)

def main():
    target=json.loads((P/'target.json').read_text(encoding="utf-8"))
    data=(ROOT/target['path']).read_bytes()
    verify_target(data,target)
    damaged=bytearray(data); damaged[target['functions'][0]['file_offset']]^=1
    try: verify_target(damaged,target)
    except ValueError as e: require(str(e)=='target digest','wrong corruption rejection')
    else: raise ValueError('corrupt target accepted')
    del damaged, data
    for name, expected in json.loads((P/'source-inputs.json').read_text(encoding="utf-8")).items():
        require(digest((V/Path(name).relative_to(SOURCE_PREFIX)).read_bytes())==expected,'source drift: '+name)
    original=(V/'db/seqno_to_time_mapping.cc').read_text(encoding="utf-8").splitlines(True)
    require(''.join(original[202:211]) in (P/'reference-decode.cc').read_text(encoding="utf-8"), 'reference excerpt drift')
    # Direct calls are verified independently of the census names.
    cs=Cs(CS_ARCH_X86,CS_MODE_64)
    calls={i.address:int(i.op_str,16) for i in cs.disasm(bytes.fromhex((P/'5f38be0.hex').read_text(encoding="utf-8")),0x5f38be0) if i.mnemonic=='call'}
    require(calls=={0x5f38c17:0x61bd540,0x5f38c3c:0x61bd540,0x5f38cce:0x61cf670,0x5f38d03:0x63f0d70},'decode call closure')
    callers=[i.address for i in cs.disasm(bytes.fromhex((P/'5f3a2e0.hex').read_text(encoding="utf-8")),0x5f3a2e0) if i.mnemonic=='call' and i.op_str=='0x5f38be0']
    require(len(callers)==1,'Add(string) caller')
    print('Target SHA-256:',SHA)
    print('Static bodies, literals, direct calls and target-byte corruption control: PASS')
    print('Add(string) call site:',hex(callers[0]))
    print(run(['rustc','+1.95.0','--version'],text=True).strip())
    print(run(['g++','--version'],text=True).splitlines()[0])
    print(run(['objdump','--version'],text=True).splitlines()[0])
    (P/'.scratch').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=P/'.scratch',prefix='replay-') as tmp:
        d=Path(tmp)
        flags=['-std=c++17','-O3','-DNDEBUG','-DROCKSDB_PLATFORM_POSIX','-DROCKSDB_LIB_IO_POSIX','-DOS_LINUX','-ffunction-sections','-fdata-sections','-fcf-protection=full','-fstack-protector-strong','-I'+str(V),'-I'+str(V/'include')]
        run(['g++',*flags,P/'reference-decode.cc',P/'reference-driver.cc',V/'util/coding.cc',V/'util/status.cc','-Wl,--gc-sections','-o',d/'reference'])
        run(['g++',*flags,'-c',P/'reference-decode.cc','-o',d/'reference.o'])
        rust=['rustc','+1.95.0','--edition=2021','-C','opt-level=3','-C','panic=abort','-A','dead_code']
        run([*rust,P/'candidate.rs','-o',d/'candidate'])
        run([*rust,'--crate-type=lib','--emit=obj',P/'candidate.rs','-o',d/'candidate.o'])
        seq,time=0x1122334455667788,0x8877665544332211
        gold=[(b'',(1,0,seq,time)),(b'\x80',(1,0,seq,time)),(b'\x00',(2,1,0,time)),(b'\x00\x00',(0,2,0,0)),(b'\xac\x02\x80',(2,2,300,time)),(b'\x80\x00\x80\x00\xff',(0,4,0,0)),(b'\x80'*10+b'\x00',(1,0,seq,time)),(b'\x00'+b'\x80'*10,(2,1,0,time)),(b'\x80'*9+b'\x02\x00',(0,11,0,0)),(b'\xff'*9+b'\x7f\x01',(0,11,(1<<64)-1,1)),(enc(1<<63)+enc((1<<64)-1)+b'abc',(0,20,1<<63,(1<<64)-1))]
        cases=[x for x,_ in gold]
        cases.extend(bytes([a,b]) for a in range(256) for b in range(256))
        values=[0,1,127,128,255,16383,16384,(1<<32)-1,1<<32,(1<<63)-1,1<<63,(1<<64)-1]
        for a in values:
            for b in values:
                x=enc(a)+enc(b)
                cases.extend([x,x+b'\x80\xff',*[x[:n] for n in range(len(x))]])
        # Every possible tenth byte, in either field, including continuation failure.
        for last in range(256):
            x=b'\x80'*9+bytes([last]);cases.extend([x+b'\x03',b'\x02'+x])
        rng=random.Random(115)
        cases.extend(bytes(rng.randrange(256) for _ in range(rng.randrange(32))) for _ in range(4096))
        payload=''.join((x.hex() or '-')+'\n' for x in cases)
        reference=run([d/'reference'],input=payload,text=True)
        candidate=run([d/'candidate'],input=payload,text=True)
        require(reference==candidate,'Rust/reference differential')
        rows=[tuple(map(int,line.split())) for line in reference.splitlines()]
        require(len(rows)==len(cases),'output cardinality')
        for n,(_,expected) in enumerate(gold): require(rows[n]==expected,'golden '+str(n))
        print('Offline cases:',len(cases),'output sha256:',digest(reference.encode()))
        print('Golden outcomes:',json.dumps(rows[:len(gold)]))
        # Real compiled negative controls, not a bypassed comparator.
        source=(P/'candidate.rs').read_text(encoding="utf-8")
        mutants={
          'strict_tenth_byte':source.replace('value |= u64::from(byte & 0x7f)', 'if i == 9 && byte > 1 { return None; }\n        value |= u64::from(byte & 0x7f)'),
          'no_first_field_commit':source.replace('pair.sequence = take_u64(input).ok_or(DecodeError::Sequence)?;', 'let sequence = take_u64(input).ok_or(DecodeError::Sequence)?;').replace('    Ok(())','    pair.sequence = sequence;\n    Ok(())',1),
          'swap_fields':source.replace('pair.sequence = take_u64','pair.time = take_u64').replace('pair.time = take_u64(input).ok_or(DecodeError::Time)?','pair.sequence = take_u64(input).ok_or(DecodeError::Time)?')}
        for name,src in mutants.items():
            require(src!=source,'ineffective mutant')
            path=d/(name+'.rs');path.write_text(src, encoding="utf-8")
            run([*rust,path,'-o',d/name])
            output=run([d/name],input=payload,text=True)
            require(output!=reference,'undetected mutant '+name)
            count=sum(a!=b for a,b in zip(reference.splitlines(),output.splitlines()))
            print('Rejected compiled mutant:',name,'differing cases:',count)
        native=bytes.fromhex((P/'5f38be0.hex').read_text(encoding="utf-8"))
        for label,path,symbol in [('Rust',d/'candidate.o','decode_pair'),('C++',d/'reference.o','_ZN7rocksdb18SeqnoToTimeMapping13SeqnoTimePair6DecodeERNS_5SliceE')]:
            raw=body(path,symbol)
            print('Full-body comparison:',json.dumps({'language':label,'target_length':len(native),'candidate_length':len(raw),'candidate_sha256':digest(raw),'raw_equal':raw==native,'normalization':'none','ABI_equal_claim':False},sort_keys=True))
            print(label+' fresh full body hex:',raw.hex())
            if label == 'C++':
                with path.open('rb') as stream:
                    elf=ELFFile(stream)
                    sym=elf.get_section_by_name('.symtab').get_symbol_by_name(symbol)[0]
                    reloc=[]
                    for sec in elf.iter_sections():
                        if isinstance(sec,RelocationSection) and sec['sh_info']==sym['st_shndx']:
                            syms=elf.get_section(sec['sh_link'])
                            for r in sec.iter_relocations():
                                off=r['r_offset']-sym['st_value']
                                if 0<=off<len(raw):
                                    require(r['r_info_type'] in (2,4),'unexpected relocation type')
                                    reloc.append({'offset':off,'kind':r['r_info_type'],'width':4,'addend':r['r_addend'],'symbol':syms.get_symbol(r['r_info_sym']).name})
                census=next(x for x in json.loads((P/'catalogue-subset.json').read_text(encoding="utf-8")) if x['start']==0x5f38be0)
                require([{k:r[k] for k in ('offset','kind','width','addend')} for r in reloc]==census['relocations'],'fresh relocation drift')
                masked_source=bytearray(raw);masked_target=bytearray(native)
                for r in reloc:
                    off=r['offset'];masked_source[off:off+4]=bytes(4);masked_target[off:off+4]=bytes(4)
                require(masked_source==masked_target,'fresh C++ normalized body')
                changed=bytearray(raw);changed[0]^=1
                for r in reloc: changed[r['offset']:r['offset']+4]=bytes(4)
                require(changed!=masked_target,'normalized comparator corruption control')
                print('Fresh C++ relocation-normalized complete body: PASS; nonrelocation corruption: rejected')
                print('Fresh C++ relocation records:',json.dumps(reloc,sort_keys=True))
        run(['g++',*flags,'-c',V/'util/coding.cc','-o',d/'coding.o'])
        helper=body(d/'coding.o','_ZN7rocksdb14GetVarint64PtrEPKcS1_Pm')
        require(helper==bytes.fromhex((P/'61bd540.hex').read_text(encoding="utf-8")),'fresh varint helper raw bytes')
        print('Fresh C++ varint helper complete raw bytes: PASS',len(helper),digest(helper))
        print('All source-only offline checks: PASS; no target execution')

if __name__=='__main__': main()
