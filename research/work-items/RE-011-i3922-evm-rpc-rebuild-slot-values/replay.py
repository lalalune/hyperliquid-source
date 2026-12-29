#!/usr/bin/env python3
"""No arguments; static ELF inspection and authored Rust only. No target execution."""
import hashlib,io,json,os,pathlib,struct,subprocess,sys
from elftools.elf.elffile import ELFFile
ROOT=pathlib.Path(__file__).resolve().parents[3]
P=pathlib.Path(__file__).resolve().parent
W=ROOT/'work/worker44/slot-values'
sys.path.insert(0,str(ROOT/'tools'))
from re011_storage_read115 import Image
from capstone import Cs,CS_ARCH_X86,CS_MODE_64

def require(ok,label):
    if not ok:raise ValueError(label)
def run(args,**kw):
    print('+',' '.join(map(str,args)),flush=True)
    subprocess.run(args,cwd=ROOT,check=True,**kw)
def static():
    im=Image((ROOT/'artifacts/node/115/hl-node').read_bytes())
    facts=json.loads((P/'observations.json').read_text(encoding="utf-8"))
    cs=Cs(CS_ARCH_X86,CS_MODE_64)
    for b in facts['bodies']:
        owner=im.owner(b['start'],b['end']-b['start'])
        require(all(owner[k]==b[k] for k in owner),'FDE/CIE/LSDA')
        require(im.offset(b['start'])==b['file_offset'],'file offset')
        body=im.read(b['start'],b['end']-b['start'])
        require(hashlib.sha256(body).hexdigest()==b['sha256'],'body SHA')
        ins=list(cs.disasm(body,b['start']))
        require(sum(i.size for i in ins)==len(body),'complete decode')
        boundaries={i.address for i in ins}
        for i in ins:
            if i.mnemonic.startswith('j') and i.op_str.startswith('0x'):
                target=int(i.op_str,16)
                if b['start']<=target<b['end']:require(target in boundaries,'local CFG edge')
    for r in facts['instructions']:
        raw=im.read(r['va'],len(bytes.fromhex(r['bytes'])))
        require(raw.hex()==r['bytes'],'witness bytes')
        i=next(cs.disasm(raw,r['va']))
        require(i.mnemonic+' '+i.op_str==r['asm'],'witness operands')
    for t in facts['tables']:
        raw=im.read(t['va'],len(bytes.fromhex(t['bytes'])))
        require(raw.hex()==t['bytes'],'jump table bytes')
        require([t['va']+x for x in struct.unpack('<'+'i'*(len(raw)//4),raw)]==t['targets'],'jump destinations')
    elf=ELFFile(io.BytesIO(im.data));section=elf.get_section_by_name('.rela.dyn')
    symbols=elf.get_section(section['sh_link'])
    relocations={r['r_offset']:r for r in section.iter_relocations()}
    for r in facts['relocations']:
        actual=relocations[r['slot']]
        require((actual['r_info_type'],actual['r_addend'],symbols.get_symbol(actual['r_info_sym']).name)==(r['kind'],r['addend'],r['symbol']),'relocation')
    for r in facts['calls']:
        raw=im.read(r['va'],len(bytes.fromhex(r['bytes'])))
        require(raw.hex()==r['bytes'],'call edge bytes')
        i=next(cs.disasm(raw,r['va']))
        require(i.mnemonic+' '+i.op_str==r['asm'],'call edge decode')
        if 'target' in r: require(int(i.op_str,16)==r['target'],'direct call target')
    print(f"call analysis: {len(facts['calls'])} calls, {len(facts['relocations'])} relocation slots",flush=True)
    # Operand checks are separate from outer digests; corruptions are re-decoded.
    semantic={0x2693609:'cmp r15, 0x20',0x1fb0b55:'cmp rax, 0xff',
              0x21e187d:'mov byte ptr [rbx], 0x14',0x1d6cbf6:'mov r12d, 0x8040a',
              0x21cfede:'mov qword ptr [rbx + 0x20], 0',0x21cfee6:'mov qword ptr [rbx + 8], rax'}
    for va,expect in semantic.items():
        i=next(cs.disasm(im.read(va,15),va));require(i.mnemonic+' '+i.op_str==expect,'semantic '+hex(va))
        bad=bytearray(i.bytes);bad[-1]^=1
        changed=list(cs.disasm(bad,va))
        require(not changed or changed[0].mnemonic+' '+changed[0].op_str!=expect,'escaped operand mutation')
    for table,index,expected in [(0x5e4664,4,0x21cfe6e),(0x5e4664,10,0x21d0008),(0x5e45b4,20,0x21cf963),(0x5d8be4,3,0x1fb0b45)]:
        raw=im.read(table+index*4,4)
        require(table+struct.unpack('<i',raw)[0]==expected,'semantic table')
        changed=bytearray(raw);changed[0]^=1
        require(table+struct.unpack('<i',changed)[0]!=expected,'escaped table mutation')
    print(f"static: {len(facts['bodies'])} FDE bodies, {len(facts['instructions'])} witnesses, 4 tables; 10 corruptions rejected",flush=True)

def build(profile):
    target=W/profile
    env=dict(os.environ,CARGO_TARGET_DIR=str(target))
    args=['cargo','+1.95.0','build','--offline','--locked','-j','2','--manifest-path','src/evm-rpc/Cargo.toml']
    if profile=='release':args+=['--release']
    run(args,env=env)
    deps=target/profile/'deps';binary=target/'checks'
    args=['rustc','+1.95.0','--edition=2021','--test',str(P/'checks.rs'),'-L','dependency='+str(deps),'-o',str(binary)]
    for name in ['evm_rpc','global_constants']:
        matches=list(deps.glob('lib'+name+'-*.rlib'));require(len(matches)==1,'unique '+name)
        args+=['--extern',name+'='+str(matches[0])]
    run(args);run([str(binary)])

def source_controls():
    source=(ROOT/'src/evm-rpc/src/handlers.rs').read_text(encoding="utf-8")
    body=source[source.index('fn parse_slot_param('):source.index('/// Zero-dependency strict RFC-8259')]
    scaffold='''#![allow(dead_code)]
#[derive(Clone)] enum JsonVal { Null, Bool(bool), Number(String), Str(String), Array(Vec<JsonVal>) }
#[derive(Debug)] struct RpcError;
impl RpcError { fn invalid_params(_: &str) -> Self {Self} }
const MSG_INVALID_PARAMS: &str = "invalid";
'''+f'#[path="{ROOT}/src/evm-rpc/src/storage_slot_text.rs"] mod storage_slot_text;\n'
    probes='''
fn main() {
 let mut expected=[0;32];expected[24..].copy_from_slice(&0x0102030405060708u64.to_be_bytes());
 assert_eq!(parse_slot_param(Some(&JsonVal::Number("72623859790382856".into()))).unwrap(),expected);
 for invalid in ["-0","1.0","1e0","18446744073709551616"] {assert!(parse_slot_param(Some(&JsonVal::Number(invalid.into()))).is_err());}
 assert!(parse_slot_param(Some(&JsonVal::Array(vec![JsonVal::Number("0".into());31]))).is_err());
 let mut a=vec![JsonVal::Number("0".into());32];a[0]=JsonVal::Number("256".into());
 assert!(parse_slot_param(Some(&JsonVal::Array(a))).is_err());
}
'''
    base=subprocess.check_output(['git','show','d448906aa8ddf1433cf75a57e8d4757c278f0a54:src/evm-rpc/src/handlers.rs'],cwd=ROOT,text=True)
    base=base[base.index('fn parse_slot_param('):base.index('/// Zero-dependency strict RFC-8259')]
    baseline_scaffold=scaffold+'impl JsonVal {fn as_str(&self)->Option<&str>{if let Self::Str(s)=self{Some(s)}else{None}}}\n'
    for name,value in [('number','JsonVal::Number("1".into())'),('array','JsonVal::Array(vec![JsonVal::Number("0".into());32])')]:
        path=W/('before-'+name+'.rs');binary=W/('before-'+name)
        path.write_text(baseline_scaffold+base+'fn main(){assert!(parse_slot_param(Some(&'+value+')).is_ok());}', encoding="utf-8")
        run(['rustc','+1.95.0','--edition=2021',str(path),'-o',str(binary)])
        result=subprocess.run([str(binary)],cwd=ROOT,capture_output=True,text=True)
        require(result.returncode!=0,'baseline unexpectedly accepts '+name)
        print('baseline rejected newly supported '+name,flush=True)
    mutants=[('little-endian','number.to_be_bytes()','number.to_le_bytes()'),
             ('short-array','items.len() == 32','items.len() == 31'),
             ('truncated-byte','u8::try_from(value).ok()','Some(value as u8)'),
             ('float-admission','text.parse().ok()','text.parse().ok()')]
    # Separate float mutant replaces the entire classification helper.
    for name,before,after in [('positive',None,None)]+mutants:
        text=body
        if name=='float-admission':
            text=text[:text.index('fn storage_slot_unsigned')]+ 'fn storage_slot_unsigned(text:&str)->Option<u64>{text.parse::<f64>().ok().map(|v|v as u64)}\n'
        elif before:
            require(before in text,'mutation anchor');text=text.replace(before,after,1)
        path=W/(name+'.rs');path.write_text(scaffold+text+probes, encoding="utf-8");binary=W/name
        run(['rustc','+1.95.0','--edition=2021',str(path),'-o',str(binary)])
        result=subprocess.run([str(binary)],cwd=ROOT,capture_output=True,text=True)
        require((result.returncode==0)==(name=='positive'),'source control '+name)
        print('source control:',name,'pass' if name=='positive' else 'rejected',flush=True)

if __name__=='__main__':
    W.mkdir(parents=True,exist_ok=True)
    static();build('debug');build('release');source_controls()
