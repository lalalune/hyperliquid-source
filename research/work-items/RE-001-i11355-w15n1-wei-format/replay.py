#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Static #115 comparison and offline tests of independently compiled Rust only."""
import hashlib, io, json, shutil, struct, subprocess, tempfile
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
HERE = Path(__file__).resolve().parent
R = json.loads((HERE/'records.json').read_text())
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64); MD.detail = True

def decoded(body, va):
    ins = list(MD.disasm(body, va))
    assert sum(i.size for i in ins) == len(body), 'incomplete decode'
    norm = bytearray(body); sites = []
    for i in ins:
        for op in i.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                k=i.address-va+i.disp_offset; norm[k:k+i.disp_size]=bytes(i.disp_size)
                sites.append((i.address-va, 'rip', i.address+i.size+op.mem.disp))
            if op.type == X86_OP_IMM and (i.group(capstone.CS_GRP_CALL) or i.group(capstone.CS_GRP_JUMP)):
                if i.imm_size == 4:
                    k=i.address-va+i.imm_offset;norm[k:k+4]=bytes(4)
                sites.append((i.address-va, 'branch', op.imm))
    return bytes(norm),sites

def body(a): return bytes.fromhex(R['functions'][hex(a)]['body']['hex'])
def run(cmd): return subprocess.check_output(cmd, text=True)
def main():
    # Frozen FDE prefixes encode pcrel/sdata4 initial_location and udata4 range.
    for a, rec in R['functions'].items():
        f=rec['fde']; b=bytes.fromhex(f['hex']); start=f['va']+8+struct.unpack_from('<i',b,8)[0]
        assert start==int(a,16)
        assert start+struct.unpack_from('<I',b,12)[0]==rec['end']
        assert len(bytes.fromhex(rec['body']['hex']))==rec['end']-start
    target=next((p/'artifacts/node/115/hl-node' for p in [Path.cwd(),*HERE.parents] if (p/'artifacts/node/115/hl-node').is_file()),None)
    if target:
        b=target.read_bytes(); assert hashlib.sha256(b).hexdigest()==R['target_sha256']
        for rec in [q for f in R['functions'].values() for q in [f['body'],f['fde']]]+list(R['data'].values()):
            raw=bytes.fromhex(rec['hex']);assert b[rec['offset']:rec['offset']+len(raw)]==raw
        e=ELFFile(io.BytesIO(b)); rel={hex(r['r_offset']):(r['r_info_type'],r['r_addend']) for r in e.get_section_by_name('.rela.dyn').iter_relocations()}
        for a,r in R['relocations'].items():assert rel[a]==(r['type'],r['addend'])
        for w in R['registered_function_records']:
            sec=next(s for s in e.iter_sections() if s['sh_addr']<=w['start'] and w['end']<=s['sh_addr']+s['sh_size'])
            off=sec['sh_offset']+w['start']-sec['sh_addr']
            assert hashlib.sha256(b[off:off+w['end']-w['start']]).hexdigest()==w['target_body_sha256']
        print('Full target digest, focused bytes, FDE prefixes and relocation records: PASS', flush=True)
    else: print('Frozen focused-slice mode: full artifact not present; no fresh artifact authentication', flush=True)
    # Check every PC-relative site of the full rejected parent pair.
    a,b=0x54c8980,0x54c8710
    na,sa=decoded(body(a),a);nb,sb=decoded(body(b),b);assert na==nb and len(sa)==len(sb)
    verdicts=[]
    for (o,k,x),(p,l,y) in zip(sa,sb):
        assert (o,k)==(p,l)
        same=x==y or (a<=x<a+len(na) and b<=y<b+len(nb) and x-a==y-b)
        if same: verdict='same referent' if x==y else 'same local offset'
        else:
            assert (x,y)==(0x54c5f30,0x54c64a0)
            nx,_=decoded(body(x),x);ny,_=decoded(body(y),y)
            assert len(nx)==len(ny)==1383 and nx!=ny
            verdict='reject: complete callee bodies differ outside relocations'
        verdicts.append(dict(offset=hex(o),kind=k,left=hex(x),right=hex(y),verdict=verdict))
    print(json.dumps({'parent_destination_audit':verdicts},sort_keys=True), flush=True)
    # A single-slot GOT load must not invent an edge from adjacent words.
    _,sites=decoded(body(0x54c5f30),0x54c5f30)
    assert (0x279,'rip',0x64e78d0) in sites
    assert all(d!=0x64e78e8 for _,_,d in sites)
    assert R['relocations']['0x64e78d0']['addend']==0x3bf61d0
    assert R['relocations']['0x64e78e8']['addend']==0x434eaa0
    print('Adjacent GOT-slot false-edge control: PASS', flush=True)
    compiler=run(['rustc','+1.95.0','--version']).strip();assert compiler=='rustc 1.95.0 (59807616e 2026-04-14)'
    print(compiler, flush=True)
    with tempfile.TemporaryDirectory(prefix='wei-replay-',dir=HERE) as temp:
        t=Path(temp);obj=t/'candidate.o'
        flags=['rustc','+1.95.0','--crate-name','wei_candidate','-C','opt-level=3','-C','panic=unwind']
        subprocess.run(flags+['--crate-type=lib','--emit=obj',str(HERE/'candidate.rs'),'-o',str(obj)],check=True)
        elf=ELFFile(io.BytesIO(obj.read_bytes()));ss=list(elf.iter_sections())
        mainsec=elf.get_section_by_name('.text.wei_format')
        helper=next(s for s in ss if s.name.startswith('.text.') and 'Name' in s.name)
        src=mainsec.data();hs=helper.data();assert len(src)==142 and len(hs)==19
        norm,ts=decoded(body(0x434eaa0),0x434eaa0);assert decoded(src,0)[0]==norm
        assert decoded(hs,0)[0]==decoded(body(0x46dd7f0),0x46dd7f0)[0]
        expected=[(7,'rip',0x7cab5e),(0x2d,'rip',0x46dd7f0),(0x41,'rip',0x64e0a98),(0x54,'rip',0x433a2e),(0x66,'rip',0x64df6f0),(0x72,'branch',0x434eb26),(0x74,'rip',0x7cab61)]
        assert ts==expected
        relsec=elf.get_section_by_name('.rela.text.wei_format');sym=elf.get_section(relsec['sh_link'])
        rels=list(relsec.iter_relocations());assert [r['r_offset'] for r in rels]==[10,48,68,87,104,119]
        source_destinations=[]
        for r in rels:
            symbol=sym.get_symbol(r['r_info_sym']); offset=r['r_offset']; name=symbol.name
            assert r['r_addend']==-4
            assert r['r_info_type']==(2 if offset in [10,48,87,119] else 9)
            if offset in [10,87,119]:
                data=ss[symbol['st_shndx']].data()[symbol['st_value']:]
                va={10:0x7cab5e,87:0x433a2e,119:0x7cab61}[offset]
                expected_data=bytes.fromhex(R['data'][hex(va)]['hex'])
                assert data==expected_data, (offset,data,expected_data)
                for j in range(len(data)):
                    bad=bytearray(data);bad[j]^=1;assert bytes(bad)!=expected_data
                assert data+b'\0'!=expected_data and data[:-1]!=expected_data
                source_destinations.append([offset,'entire source data object',data.hex()])
            elif offset==48:
                assert ss[symbol['st_shndx']].name==helper.name
                source_destinations.append([offset,'complete Name::fmt body checked',hex(0x46dd7f0)])
            else:
                marker={68:'3impy',104:'3fmt5write'}[offset];assert marker in name
                source_destinations.append([offset,name])
        hr=elf.get_section_by_name('.rela'+helper.name);hrel=list(hr.iter_relocations());assert len(hrel)==1
        hsym=elf.get_section(hr['sh_link']).get_symbol(hrel[0]['r_info_sym']).name
        assert '9Formatter3pad' in hsym and hrel[0]['r_offset']==15
        assert decoded(body(0x46dd7f0),0x46dd7f0)[1]==[(13,'rip',0x64df720)]
        print(json.dumps({'source_destinations':source_destinations,'helper_destination':hsym},sort_keys=True), flush=True)
        # No field is silently ignored: each byte mutation must break code or destinations.
        rejected=0
        for j in range(142):
            mut=bytearray(body(0x434eaa0));mut[j]^=1
            try: ok=decoded(mut,0x434eaa0)==(norm,expected)
            except AssertionError:ok=False
            assert not ok, j
            rejected+=1
        print('Full function comparison: PASS; six 4-byte relocation fields only; helper comparison: PASS', flush=True)
        print(f'Corruption controls: {rejected} single-byte changes rejected (including masked displacement fields)', flush=True)
        test=t/'candidate-tests'
        subprocess.run(flags+['--test',str(HERE/'candidate.rs'),'-o',str(test)],check=True)
        print(run([str(test)]).strip(), flush=True)
        # Stable comparison identities, independent of object symbol spelling/path metadata.
        print(json.dumps({'normalized_main_sha256':hashlib.sha256(norm).hexdigest(),'normalized_helper_sha256':hashlib.sha256(decoded(hs,0)[0]).hexdigest()},sort_keys=True), flush=True)
    print('No parent copy promoted; standard-library transitive closure and concrete original type remain unproved.', flush=True)
if __name__=='__main__':main()
