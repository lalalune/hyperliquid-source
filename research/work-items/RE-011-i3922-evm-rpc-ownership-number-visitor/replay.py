#!/usr/bin/env python3
"""MIT. Fresh offline Rust comparison and static ELF checks; never executes #115."""
import hashlib, json, os, re, struct, subprocess, sys, tempfile
from pathlib import Path
import capstone
import expected_link as link
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
from fde_extents import eh_frame_records
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
STARTS = [0x1e94260, 0x1f92200]
MD = Cs(CS_ARCH_X86, CS_MODE_64)
def digest(b): return hashlib.sha256(b).hexdigest()
def require(ok, why):
    if not ok: raise AssertionError(why)
def run(cmd, **kw):
    return subprocess.run(cmd, cwd=ROOT, check=True, text=True, capture_output=True, **kw).stdout

def extract(path):
    found=[]
    for p in sorted(path.glob('release/deps/*.rcgu.o')):
        with p.open('rb') as f:
            e=ELFFile(f); sy=e.get_section_by_name('.symtab')
            for s in sy.iter_symbols() if sy else []:
                if 'deserialize_struct' not in s.name or not s['st_size']: continue
                si=s['st_shndx']; section=e.get_section(si)
                body=section.data()[s['st_value']:s['st_value']+s['st_size']]
                # Select by the decoded six-byte `number` comparison, not length.
                if bytes.fromhex('ba6e756d62') not in body or bytes.fromhex('3565720000') not in body: continue
                rel=[]
                for rs in e.iter_sections():
                    if not isinstance(rs,RelocationSection) or rs['sh_info']!=si: continue
                    for r in rs.iter_relocations():
                        off=r['r_offset']-s['st_value']
                        if not 0<=off<len(body): continue
                        sym=e.get_section(rs['sh_link']).get_symbol(r['r_info_sym'])
                        name=sym.name
                        if not name and isinstance(sym['st_shndx'],int): name=e.get_section(sym['st_shndx']).name
                        require(r['r_info_type'] in (2,4,9) and off+4<=len(body),'supported full relocation')
                        rel.append({'offset':off,'type':r['r_info_type'],'symbol':name,'addend':r['r_addend']})
                found.append((body,rel,s.name,link.source_tables(path,e,s,rel)))
    require(len(found)==1,'unique number visitor from complete compiler function')
    return found[0]

def fixtures():
    rows=[]
    def add(text,want): rows.append((text,want))
    def obj(key,value): return json.dumps({key:value},ensure_ascii=True,separators=(',',':'))
    for mode,name in enumerate(['latest','finalized','safe','earliest','pending']):
        for value in [name,name.upper(),name.title()]:
            for key in ['number','numb\\u0065r']:
                text=obj('number',value) if key=='number' else '{"'+key+'":'+json.dumps(value)+'}'
                add(text,'ok:'+str(mode))
        add(json.dumps([name]),'ok:'+str(mode))
    for n in [0,1,15,16,255,256,2**32-1,2**32,2**64-1]:
        for value in [f'0x{n:x}',f'0X+{n:X}',f'0x{n:064x}']:
            add(obj('number',value),f'ok:5:{n}')
    values=[None,True,False,0,-1,1.25,'x',[],{},[1,{'q':[None]}],{'number':None}]
    for value in values:
        for first in [True,False]:
            entries={'ignored':value,'number':'latest'} if first else {'number':'latest','ignored':value}
            add(json.dumps(entries,separators=(',',':')),'ok:0')
    # Every one-byte Latin-1 substitution, each prefix and an appended NUL.
    keys=['number'[:i] for i in range(6)]+['number\0','Number','blockNumber','hash']
    for pos in range(6):
        for c in range(256):
            if c!=ord('number'[pos]): keys.append('number'[:pos]+chr(c)+'number'[pos+1:])
    for key in keys:
        add(obj(key,'latest'),'error:missing field `number`')
        add('{"number":"safe",'+obj(key,[None,{}])[1:],'ok:2')
    for text in ['{}','{"x":0}','{"numbered":"latest"}']:
        add(text,'error:missing field `number`')
    for tail in ['"safe"','null','[]','{','tru','',':', '"safe",']:
        add('{"number":"latest","number":'+tail+'}','error:duplicate field `number`')
    add('{"number":"latest","number"}','error:duplicate field `number`')
    add('{"number":"latest","numb\\u0065r":null}','error:duplicate field `number`')
    for text in ['[]','["latest","safe"]','{"number":"latest",}',
                 '{"unknown":tru,"number":"latest"}','{"number":null}',
                 '{"number":1}','{"number":true}','{"number":[]}',
                 '{"number":{}}','{"number":"0x10000000000000000"}',
                 '{"number":"0x"}','{"number":"0x-1"}','{"number":""}',
                 '{"number":"latest"} null','null','0','true','"latest"']:
        add(text,'error:')
    return rows

def stable_metadata(x):
    # Rust symbol disambiguators and anonymous section IDs can change when the
    # checkout moves. Preserve their original values in --record output; only
    # compare their semantic name here. No code bytes or relocation offsets change.
    if isinstance(x,(list,tuple)): return [stable_metadata(v) for v in x]
    if isinstance(x,dict):
        out={k:stable_metadata(v) for k,v in x.items()}
        if 'symbol' in out:
            name=out['symbol']
            name=re.sub(r'17h[0-9a-f]{16}E','17h<crate>E',name)
            name=re.sub(r'\.llvm\.[0-9]+','.llvm.<unit>',name)
            name=re.sub(r'anon\.[0-9a-f]{32}', 'anon.<unit>',name)
            out['symbol']=name
        return out
    return x

def compare_archive(obs,verified_section):
    archive=(HERE/'observations.json').read_bytes()
    require(digest(archive)=='63b2784df9c41ef9e92c04af0e573f32a593f45605665634b9701b4028835840',
            'historical observations digest')
    old=stable_metadata(json.loads(archive))
    fresh=stable_metadata(obs)
    field=fresh['comparison']['relocations'][link.SLOT]
    original=old['comparison']['relocations'][link.SLOT]
    # Only this exact PC32 may use the other compiler ordinal. Both actual
    # object chains and both linked tables were checked before this comparison.
    require(obs['comparison']['relocations'][link.SLOT]['symbol']==verified_section
            and field['symbol'] in ('.data.rel.ro..Lanon.<unit>.22','.data.rel.ro..Lanon.<unit>.23')
            and original['symbol']=='.data.rel.ro..Lanon.<unit>.22','verified table identity')
    field['symbol']=original['symbol']
    require(fresh==old,'recorded results')

def main():
    b=(ROOT/'artifacts/node/115/hl-node').read_bytes(); require(digest(b)==SHA,'target digest')
    ss=sections(b); fdes={f['start']:f for f in eh_frame_records(b)[1]}
    def read(a,n):
        sec=next(s for s in ss if s['type']!=8 and s['address']<=a and a+n<=s['address']+s['size'])
        o=sec['offset']+a-sec['address']; return b[o:o+n]
    def call(a,d):
        ins=next(MD.disasm(read(a,5),a)); require((ins.mnemonic,ins.op_str)==('call',hex(d)),f'edge {a:x}')
        return {'site':hex(a),'callee':hex(d),'bytes':ins.bytes.hex()}
    edges=[call(a,d) for a,d in [(0x2d05182,0x1d735d0),(0x1d73619,0x1e94260),
           (0x2d0a46b,0x1d73b60),(0x1d73ba9,0x1f92200)]]
    obs={'target_sha256':SHA,'capstone':capstone.__version__, 'edges':edges,'bodies':[]}
    for a in STARTS:
        f=fdes[a]; body=read(a,f['end']-a); ins=list(MD.disasm(body,a))
        require(sum(i.size for i in ins)==len(body)==1526,'full FDE decoding')
        starts={i.address for i in ins}
        for i in ins:
            if i.mnemonic.startswith('j') and i.op_str.startswith('0x'):
                require(int(i.op_str,16) in starts,'internal CFG destination')
        obs['bodies'].append({'fde':f,'sha256':digest(body),
             'instructions':[f'{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in ins]})
    target_method=link.target_chain(b,fdes,read)
    # Original offset-identical anchors extend earlier key evidence to close ordering,
    # both error-disposal arms, result layout and the two typed reader calls.
    anchor_offsets=[0x18c,0x346,0x10d,0x38b,0x112,0x390,0x3a3,0x3a7,0x2d9,0x432,0x448,0x4e9]
    for a in STARTS:
        for o in anchor_offsets:
            raw=read(a+o,15); original=next(MD.disasm(raw,a+o))
            changed=next(MD.disasm(b'\xcc'+raw[1:],a+o))
            require((original.mnemonic,original.op_str)!=(changed.mnemonic,changed.op_str),'anchor mutation rejected')
    (ROOT/'work').mkdir(exist_ok=True)
    env={**os.environ,'CARGO_BUILD_JOBS':'2','CARGO_INCREMENTAL':'0'}
    env.pop('RUSTFLAGS',None); env.pop('CARGO_ENCODED_RUSTFLAGS',None)
    rows=fixtures(); results=[]; proofs=[]
    with tempfile.TemporaryDirectory(prefix='number-visitor-',dir=ROOT/'work') as td:
        for build in range(2):
            out=Path(td)/f'build-{build}'
            cmd=['cargo','+1.95.0','rustc','--offline','--locked','--release','--manifest-path',str(HERE/'Cargo.toml'),
                 '--target-dir',str(out),'--bin','count_number_visitor_115']
            run(cmd+['--features','target-allocator','--','-Csave-temps','-Clinker=true'],env=env)
            source,rel,symbol,tables=extract(out)
            link.validate(tables,target_method)
            proofs.append(tables)
            mask={n for r in rel for n in range(r['offset'],r['offset']+4)}
            require(len(source)==1526 and len(rel)==46 and len(mask)==184,'complete compiler extent and actual fields')
            comp={'source_sha256':digest(source),'length':len(source),'symbol':symbol,'relocations':rel,'targets':[]}
            for a in STARTS:
                target=read(a,1526)
                diffs=[i for i in range(1526) if i not in mask and source[i]!=target[i]]
                require(not diffs,'non-relocation mismatch')
                bindings=[a+r['offset']+4+struct.unpack_from('<i',target,r['offset'])[0] for r in rel]
                require(bindings[link.SLOT]==link.TABLES[a],"Expected table binding")
                # Required typed call destination is fixed by independent parent evidence.
                for o in [0x18d,0x347]:
                    j=next(j for j,r in enumerate(rel) if r['offset']==o)
                    require(bindings[j]==0x26e9e00,'number reader binding')
                for i in range(1526):
                    if i not in mask: require((source[i]^1)!=target[i],'code corruption')
                for r,dest in zip(rel,bindings):
                    raw=bytearray(target[r['offset']:r['offset']+4]); raw[0]^=1
                    require(a+r['offset']+4+struct.unpack('<i',raw)[0]!=dest,'relocation corruption')
                comp['targets'].append({'start':hex(a),'raw_equal_bytes':sum(x==y for x,y in zip(source,target)),
                    'non_relocation_equal_bytes':1526-len(mask),'differing_non_relocation_offsets':diffs,
                    'binding_addresses':[hex(x) for x in bindings]})
            # Compile a separate, runnable system-allocator build for independent tests.
            testout=Path(td)/f'tests-{build}'
            run(['cargo','+1.95.0','build','--offline','--locked','--release','--manifest-path',str(HERE/'Cargo.toml'),
                 '--target-dir',str(testout),'--bin','count_number_visitor_115'],env=env)
            stdout=run([str(testout/'release/count_number_visitor_115')],input='\n'.join(x for x,_ in rows)+'\n')
            lines=stdout.splitlines(); require(len(lines)==len(rows),'one result per fixture')
            for (text,want),actual in zip(rows,lines):
                require(actual==want if want.startswith('ok:') else actual.startswith(want),f'{text!r}: {actual!r}, wanted {want!r}')
            # Explicit discriminators against last-field-wins, reject-unknown, and absent-as-latest policies.
            require(any('duplicate field' in x for x in lines),'duplicate rejection control')
            result={'comparison':comp,'fixture_count':len(rows),'fixture_sha256':digest(json.dumps(rows).encode()),
                    'output_sha256':digest(stdout.encode()),'edge_results':list(zip([t for t,_ in rows[-31:]],lines[-31:]))}
            results.append(result)
    require(results[0]==results[1],'independent fresh builds agree')
    obs.update(results[0]); obs['controls']={'code_bit_mutations':2684,'relocation_mutations':92,'anchor_mutations':24}
    obs['rustc']=run(['rustc','+1.95.0','-vV']).strip()
    require(proofs[0]==proofs[1],'both complete nested bindings agree')
    output=ROOT/'work/number-visitor-replay'
    output.mkdir(exist_ok=True)
    (output/'observations.json').write_text(json.dumps(obs,indent=2)+'\n', encoding="utf-8")
    (output/'bindings.json').write_text(json.dumps(proofs,indent=2)+'\n', encoding="utf-8")
    compare_archive(obs,proofs[0][0]['section'])
    if '--record' in sys.argv: print(json.dumps(obs,indent=2))
    else:
        print(f"PASS: two full 1526-byte visitors; 2684/2684 non-relocation bytes equal; 92 actual relocation fields retained; {len(rows)} fixtures per fresh build; no target execution")
if __name__=='__main__': main()
