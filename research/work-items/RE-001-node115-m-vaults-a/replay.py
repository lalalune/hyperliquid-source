# SPDX-License-Identifier: MIT
import csv, hashlib, struct, subprocess, tempfile
from pathlib import Path
import capstone as cs
from elftools.elf.elffile import ELFFile

P = Path(__file__).resolve().parent.relative_to(Path.cwd())
A, B = 0x44ad030, 0x44ad9d4
sha = lambda data: hashlib.sha256(data).hexdigest()
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True

def decode(data, start=0):
    ins = list(md.disasm(data, start))
    if not (sum(i.size for i in ins) == len(data)):
        raise AssertionError()
    return ins

def read(elf, va, n):
    elf.stream.seek(next(elf.address_offsets(va)))
    return elf.stream.read(n)

def target():
    f = open('artifacts/node/115/hl-node','rb')
    digest = hashlib.file_digest(f,'sha256').hexdigest()
    if not (digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'):
        raise AssertionError()
    e = ELFFile(f)
    with open('work/index/node-115-fde.tsv') as index:
        row = next(r for r in csv.DictReader(index, delimiter='\t') if int(r['start_va'],16)==A)
    if not (int(row['end_va'],16)==B and row['section']=='.text'):
        raise AssertionError()
    addr=int(row['fde_va'],16)
    header=read(e,addr,16)
    length,back,delta,size=struct.unpack('<IIiI',header)
    cie=addr+4-back
    if not (cie==0x103d604 and read(e,cie+24,1)==b'\x1b'):
        raise AssertionError()
    if not (addr+8+delta==A and size==B-A):
        raise AssertionError()
    slot=0x64e7998
    caller=decode(read(e,0x2bef6cd,6),0x2bef6cd)[0]
    if not (caller.mnemonic=='call' and caller.address+caller.size+caller.disp==slot):
        raise AssertionError()
    rels={r['r_offset']:r['r_addend'] for r in e.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==8}
    if not (rels[slot]==A):
        raise AssertionError()
    print('node115',digest,'FDE',hex(addr),header.hex(),hex(A),hex(B))
    print('xref',hex(caller.address),caller.bytes.hex(),hex(slot),'RELATIVE',hex(A))
    data=read(e,A,B-A)
    for i in decode(data,A):
        if i.mnemonic=='call':
            dest=i.operands[0].imm if i.operands[0].type==cs.CS_OP_IMM else rels[i.address+i.size+i.disp]
            print(hex(i.address),i.bytes.hex(),hex(dest))
        if i.mnemonic=='divsd':
            if not (i.address+i.size+i.disp==0x459380 and read(e,0x459380,8)==struct.pack('<d',10000)):
                raise AssertionError()
    return data

def compare(t,b,name):
    left,right=decode(t),decode(b)
    # Ordered exact instruction LCS, with no wildcard operands.
    dp=[0]*(len(right)+1)
    for i in left:
        old,dp=dp,[0]
        for j,k in enumerate(right):
            dp.append(old[j]+1 if i.bytes==k.bytes else max(old[j+1],dp[-1]))
    print(name,len(b),sha(b),'insns',len(right),'calls',sum(i.mnemonic=='call' for i in right),
          'same offset bytes',sum(a==c for a,c in zip(t,b)),'exact instruction LCS',dp[-1])

def facts(data):
    ins=decode(data)
    for n in (101,251,4000000,1000):
        hits=[i for i in ins if i.mnemonic=='cmp' and i.operands[-1].type==cs.CS_OP_IMM and i.operands[-1].imm==n]
        if not (len(hits)==1):
            raise AssertionError(n)
        yield hits[0]
    for n in (0xb5,0xb6,0xb7):
        hits=[i for i in ins if i.mnemonic=='mov' and i.operands[0].type==cs.CS_OP_MEM and i.disp==n and i.operands[0].size==1]
        if not (len(hits)==1):
            raise AssertionError(n)
        yield hits[0]
    for n in (32,40):
        hits=[i for i in ins if i.mnemonic=='lea' and i.disp==n and i.operands[1].mem.base!=cs.x86.X86_REG_RSP]
        if not (len(hits)>=2):
            raise AssertionError(n)
        yield from hits
    for n in (16,8):
        hits=[i for i in ins if i.mnemonic=='or' and i.disp==n]
        if not (hits):
            raise AssertionError(n)
        yield from hits

def run(tmp):
    t=target()
    compare(t,t,'target')
    flags=['rustc','+1.95.0','--edition=2024','-O','-C','overflow-checks=yes']
    for mode in ['baseline','candidate']:
        obj=tmp/(mode+'.o')
        subprocess.run(flags+['--crate-type=lib','--emit=obj','--cfg',mode,str(P/'modify.rs'),'-o',obj],check=True)
        e=ELFFile(obj.open('rb'))
        b=e.get_section_by_name('.text.modify').data()
        sym=e.get_section_by_name('.symtab').get_symbol_by_name('modify')[0]
        if not (sym['st_size']==len(b) and sym['st_value']==0):
            raise AssertionError()
        compare(t,b,mode)
        rel=e.get_section_by_name('.rela.text.modify')
        syms=e.get_section(rel['sh_link'])
        calls=[]
        for r in rel.iter_relocations():
            s=syms.get_symbol(r['r_info_sym'])
            if 'advance' in s.name: calls.append(r['r_offset'])
            if mode=='candidate':
                print('rel',hex(r['r_offset']),r['r_info_type'],r['r_addend'],s.name or e.get_section(s['st_shndx']).name)
        if not (len(calls)==(2 if mode=='candidate' else 0)):
            raise AssertionError()
    for label,data in [('target',t),('candidate',b)]:
        print(label,'offset:raw')
        print(' '.join(f'{i.address:x}:{i.bytes.hex()}' for i in facts(data)))
    for i in list(facts(b))[:7]:
        bad=bytearray(b)
        bad[i.address+(i.imm_offset or i.disp_offset)]^=1
        try: list(facts(bytes(bad)))
        except AssertionError: continue
        raise AssertionError('undetected corruption')
    print('7/7 object operand bit flips rejected')
    for name,digest in [('src/node115-base/src/l1_map.rs','92e1b4a9fc789ac6f75a1f50d034b079959c85fdbf2395e54ac895dcf24ac1e2'),('src/vaults/tests/vault_modify_115.tsv','a40ed7e2db811ba3ec9dbe174c5ea4615170787d300b57039daa3a5beca3620a')]:
        if not (sha(Path(name).read_bytes())==digest):
            raise AssertionError()
    source=(P/'modify.rs').read_text()
    for mode in ['original','mutant']:
        src=P/'modify.rs'
        if mode=='mutant':
            src=tmp/'mutant.rs'
            changed=source.replace('if c > 1000','if c >= 1000').replace('../../../src/',str(Path('src').resolve())+'/')
            for module in ('hooks','cases'):
                changed=changed.replace(f'mod {module};',f'#[path="{P.resolve()}/{module}.rs"] mod {module};')
            src.write_text(changed)
        exe=tmp/mode
        subprocess.run(flags+['--test',str(src),'-o',exe],check=True)
        res=subprocess.run([exe,'cases::','--test-threads=1','--nocapture'],capture_output=True,text=True)
        if mode=='original':
            if not (res.returncode==0 and '2 passed' in res.stdout):
                raise AssertionError((res.stdout,res.stderr))
            print(next(l for l in res.stdout.splitlines() if '148 target' in l),'layout OK')
        else:
            if not (res.returncode==101 and 'assertion `left == right` failed' in res.stderr):
                raise AssertionError(res.stderr)
            print('commission >=1000 mutant rejected',res.stderr.split('failed: ')[1].splitlines()[0])

if __name__=='__main__':
    if not (__debug__):
        raise AssertionError()
    with tempfile.TemporaryDirectory(dir='work') as d:
        run(Path(d))
