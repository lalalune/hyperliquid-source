#!/usr/bin/env python3
"""Static target checks and authored Rust tests only; no tracked-file writes."""
import hashlib, json, os, pathlib, re, subprocess, sys
ROOT = pathlib.Path(__file__).resolve().parents[3]
PACKET = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT/'tools'))
import re011_storage_read115 as old
import capstone

def require(ok, message):
    if not ok: raise ValueError(message)

def static():
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    im=old.Image(data) # whole SHA, parsed FDEs and unwind index; static only
    old.check_all(im)
    facts=json.loads((PACKET/'observations.json').read_text(encoding="utf-8"))
    cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    for record in facts['bodies']:
        va=int(record['start'],16);end=int(record['end'],16)
        owner=im.owner(va,end-va)
        require(owner['start']==va and owner['end']==end,'FDE extent')
        require(hex(owner['fde'])==record['fde'],'FDE record')
        require(hashlib.sha256(im.read(va,end-va)).hexdigest()==record['sha256'],'body digest')
    for witness in facts['instructions']:
        va=int(witness['va'],16);raw=bytes.fromhex(witness['bytes'])
        require(im.read(va,len(raw))==raw,'instruction bytes')
        ins=list(cs.disasm(raw,va))
        require(len(ins)==1 and ins[0].size==len(raw),'instruction extent')
        require((ins[0].mnemonic+' '+ins[0].op_str).rstrip()==witness['asm'],'instruction semantics')
    # Deeper prefix facts reject changed operands without relying on outer SHA.
    class Changed:
        def __init__(self, va): self.va=va
        def read(self, va, n):
            raw=bytearray(im.read(va,n))
            if va <= self.va < va+n: raw[self.va-va]^=1
            return bytes(raw)
    for va in [0x29fe3cb,0x29fe3fd,0x29fe40d,0x29fe41d]:
        try: old.radix_prefixes(Changed(va))
        except ValueError: pass
        else: raise ValueError('prefix corruption escaped')
    print('static: full digest; 7 complete FDE extents/hashes; compact instructions; 4 prefix corruptions rejected',flush=True)

def run(args, **kw):
    print('+ '+' '.join(map(str,args)),flush=True)
    subprocess.run(args,cwd=ROOT,check=True,**kw)

def build(profile):
    directory=ROOT/'work/worker44/slot-replay'/profile
    env=dict(os.environ,CARGO_TARGET_DIR=str(directory))
    args=['cargo','+1.95.0','build','--offline','--locked','-j','2','--manifest-path','src/evm-rpc/Cargo.toml']
    if profile=='release':args+=['--release']
    run(args,env=env)
    deps=directory/profile/'deps'
    def lib(name):
        matches=list(deps.glob('lib'+name+'-*.rlib'))
        require(len(matches)==1,'ambiguous library '+name)
        return str(matches[0])
    binary=directory/'slot-checks'
    run(['rustc','+1.95.0','--edition=2021','--test',str(PACKET/'checks.rs'),'-L','dependency='+str(deps),'--extern','evm_rpc='+lib('evm_rpc'),'--extern','global_constants='+lib('global_constants'),'-o',str(binary)])
    run([str(binary),'--nocapture'])
    # These edits are confined to ignored work and compiled as standalone probes.
    if profile=='debug':
        source=(ROOT/'src/evm-rpc/src/storage_slot_text.rs').read_text(encoding="utf-8")
        mutations=[('chunk-width', 'if count == 19 {','if count == 18 {','&format!("{}!", "9".repeat(90))','Err(SlotTextError::InvalidDigit)'),
                   ('fixed-priority','if fixed.len() == 64 {','if false {','&"1".repeat(64)','Ok([0x11;32])'),
                   ('reverse-walk','bytes.iter().rev()','bytes.iter()','"0x12"','{ let mut x=[0;32]; x[31]=0x12; Ok(x) }')]
        for name,before,after,argument,expected in mutations:
            require(before in source,'mutation source missing')
            candidate=directory/(name+'.rs')
            candidate.write_text(source.replace(before,after,1)+f'\nfn main() {{ assert_eq!(decode_storage_slot_text({argument}), {expected}); }}\n', encoding="utf-8")
            output=directory/name
            run(['rustc','+1.95.0','--edition=2021',str(candidate),'-o',str(output)])
            proc=subprocess.run([str(output)],capture_output=True,cwd=ROOT)
            require(proc.returncode!=0,'Rust mutation escaped: '+name)
            print('Rust mutation rejected: '+name,flush=True)

def baseline():
    revision='2d65fbbc2e27abef5b81df19bac953bd982b7eb6'
    destination=ROOT/'work/worker44/slot-baseline'
    paths=subprocess.check_output(['git','ls-tree','-r','--name-only',revision,'src/evm-rpc'],cwd=ROOT,text=True).splitlines()
    for path in paths:
        if '/tests/' in path or path.endswith('README.md'): continue
        data=subprocess.check_output(['git','show',revision+':'+path],cwd=ROOT)
        relative=pathlib.Path(path).relative_to('src/evm-rpc')
        target=destination/relative
        target.parent.mkdir(parents=True,exist_ok=True)
        if relative.as_posix()=='Cargo.toml':
            text=data.decode()
            text=re.sub(r'path = "(\.\./[^"\n]+)"', lambda m: 'path = "'+str((ROOT/'src/evm-rpc'/m[1]).resolve())+'"',text)
            data=text.encode()
        target.write_bytes(data)
    env=dict(os.environ,CARGO_TARGET_DIR=str(destination/'build'))
    run(['cargo','+1.95.0','build','--offline','--locked','-j','2','--manifest-path',str(destination/'Cargo.toml')],env=env)
    original=(PACKET/'checks.rs').read_text(encoding="utf-8")
    test=original[original.index('#[test]\nfn actual_storage_handler'):]
    test='use evm_rpc::{EvmRpcServer, ExpensiveCallLimiter, InMemoryEvmRpcBackend};\nuse global_constants::ChainName;\n'+test
    (destination/'before.rs').write_text(test, encoding="utf-8")
    deps=destination/'build/debug/deps'
    args=['rustc','+1.95.0','--edition=2021','--test',str(destination/'before.rs'),'-L','dependency='+str(deps)]
    for name in ['evm_rpc','global_constants']:
        libraries=list(deps.glob('lib'+name+'-*.rlib'))
        require(len(libraries)==1,'baseline library ambiguity')
        args+=['--extern',name+'='+str(libraries[0])]
    binary=destination/'before'
    run(args+['-o',str(binary)])
    result=subprocess.run([str(binary),'--nocapture'],cwd=ROOT,text=True,capture_output=True)
    (destination/'failure.log').write_text(result.stdout+result.stderr, encoding="utf-8")
    require(result.returncode==101 and '-32602' in result.stderr,'expected baseline admission failure')
    print('BASELINE: same storage-handler test rejects decimal "10" with -32602 at '+revision,flush=True)

if __name__=='__main__':
    os.chdir(ROOT)
    static()
    print(subprocess.check_output(['rustc','+1.95.0','--version'],text=True).strip())
    print('Python '+sys.version.split()[0]+'; Capstone '+capstone.__version__)
    baseline();build('debug');build('release')
    print('PASS: 8 Rust test runs plus 3 source corruption controls; no target execution')
