#!/usr/bin/env python3
"""MIT; offline static evidence replay. Never executes captured instructions."""
import hashlib,json,re,struct,subprocess,sys
from pathlib import Path
import capstone
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[3]
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'tools'))
from elf_index import sections
from fde_extents import eh_frame_records,uleb
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
EXTENTS={0x2308120:0x23082ff,0x2308f50:0x2309021}
EXPECTED_ROWS={0x2308120:[[0x2308120,434,0,0],[0x23082d2,5,0x23082e4,0],[0x23082d7,40,0,0]],0x2308f50:[[0x2308f8e,5,0x2308fda,0],[0x2308f93,142,0,0]]}
def read(data,secs,va,n):
    if n<0:raise ValueError('negative length')
    matches=[s for s in secs if s['type']!=8 and s['address']<=va and va+n<=s['address']+s['size']]
    if len(matches)!=1:raise ValueError('unbacked range')
    s=matches[0];o=s['offset']+va-s['address'];return data[o:o+n]
def lsda(raw,start,end):
    if raw[:3]!=b'\xff\xff\x01':raise ValueError('encoding')
    length,p=uleb(raw,3,len(raw));stop=p+length
    if stop>len(raw):raise ValueError('truncated')
    rows=[]
    while p<stop:
        v=[]
        for _ in range(4):x,p=uleb(raw,p,stop);v.append(x)
        off,n,pad,action=v
        if n==0 or start+off+n>end or action or (pad and not start<=start+pad<end):raise ValueError('range/action')
        rows.append([start+off,n,start+pad if pad else 0,action])
    return rows,raw[:stop]
def pad_at(rows,pc):
    hits=[r for r in rows if r[0]<=pc<r[0]+r[1]]
    assert len(hits)<=1
    return hits[0][2] if hits else 0

def collect():
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    assert hashlib.sha256(data).hexdigest()==SHA
    secs=sections(data);_,fdes=eh_frame_records(data,secs)
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    funcs=[];imap={};lines=[]
    for start,end in EXTENTS.items():
        f=next(f for f in fdes if f['start']==start);assert f['end']==end
        body=read(data,secs,start,end-start);ins=list(md.disasm(body,start));assert sum(i.size for i in ins)==len(body)
        imap.update({i.address:i for i in ins})
        out=subprocess.check_output(['objdump','-d','-Mintel','--insn-width=16',f'--start-address={start}',f'--stop-address={end}',str(ROOT/'artifacts/node/115/hl-node')],text=True)
        assert [int(x,16) for x in re.findall(r'^\s*([0-9a-f]+):\s+[0-9a-f]{2}',out,re.M)]==[i.address for i in ins]
        rows,raw=lsda(read(data,secs,f['lsda'],64),start,end);assert rows==EXPECTED_ROWS[start]
        for a,n,pad,_ in rows:
            assert a in imap and a+n in set(imap)|{end} and (not pad or pad in imap)
        funcs.append(dict(fde=f,sha256=hashlib.sha256(body).hexdigest(),lsda=raw.hex(),rows=rows))
        for i in ins:
            if start==0x2308f50 or i.address>=0x230827c:
                lines.append(f'{i.address:#x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}'.rstrip())
    # Exact ABI/CFG anchors independent of the stored output comparison.
    anchors={0x2308f58:('mov','rax, qword ptr [rdi]'),0x2308f5d:('and','ecx, 3'),
      0x2308f60:('lea','edx, [rcx - 2]'),0x2308f63:('cmp','edx, 2'),0x2308f66:('jb','0x2308f6d'),
      0x2308f68:('test','rcx, rcx'),0x2308f6b:('jne','0x2308f79'),
      0x2308f79:('lea','rbx, [rax - 1]'),0x2308f7d:('mov','r14, qword ptr [rax - 1]'),
      0x2308f81:('mov','r12, qword ptr [rax + 7]'),0x2308f85:('mov','rax, qword ptr [r12]'),
      0x2308f8e:('mov','rdi, r14'),0x2308f91:('call','rax'),
      0x2308fbf:('mov','esi, 0x18'),0x2309009:('mov','esi, 0x18'),
      0x230827c:('mov','rbx, qword ptr [rdi + 8]'),0x2308280:('mov','rax, qword ptr [rbx]'),
      0x23082ce:('lea','rdi, [rbx + 8]'),0x23082d2:('call','0x2308f50'),
      0x23082d7:('mov','esi, 0x28'),0x23082e7:('mov','esi, 0x28'),
      0x23082e4:('mov','r14, rax'),0x23082f7:('mov','rdi, r14'),
      0x2308fda:('mov','r15, rax'),0x2309019:('mov','rdi, r15')}
    for a,want in anchors.items():assert (imap[a].mnemonic,imap[a].op_str)==want
    for a in (0x2308fa2,0x2308fec):assert read(data,secs,a,20).hex()=='f3480fbcc831d24839f00f47d14883f8110f43d1'
    release=[0x230820a,0x230829d,0x23082f1,0x2308fb9,0x2308fd4,0x2309003,0x2309013]
    for a in release:
        b=read(data,secs,a,6);assert b[:2] in (b'\xff\x15',b'\xff\x25') and a+6+struct.unpack_from('<i',b,2)[0]==0x64df4a0
    for a in (0x23082fa,0x230901c):assert imap[a].op_str=='0x63f0a50'
    # Primary dispatch provenance and two snapshot-selector call sites.
    cell=0x5e9d98+4*(194-61);assert 0x5e9d98+struct.unpack('<i',read(data,secs,cell,4))[0]==0x230827c
    xrefs=[]
    for a in (0x22b7b1e,0x22b7b94):
        b=read(data,secs,a,5);assert b[0]==0xe8 and a+5+struct.unpack_from('<i',b,1)[0]==0x2308120
        xrefs.append([hex(a),b.hex(),'0x2308120'])
    rela=next(s for s in secs if s['name']=='.rela.dyn')
    rel=[list(struct.unpack_from('<QQq',data,o)) for o in range(rela['offset'],rela['offset']+rela['size'],24) if struct.unpack_from('<Q',data,o)[0]==0x64df4a0]
    assert rel==[[0x64df4a0,8,0x635de30]]
    return dict(target_sha256=SHA,functions=funcs,release_sites=[hex(x) for x in release],relocation=rel,tag194_cell=[hex(cell),read(data,secs,cell,4).hex()],snapshot_xrefs=xrefs), '\n'.join(lines)+'\n'

def controls(record):
    rejected=0;boundaries=0
    for f in record['functions']:
        start=f['fde']['start'];end=f['fde']['end'];raw=bytes.fromhex(f['lsda']);want=EXPECTED_ROWS[start]
        for n in range(len(raw)):
            try:lsda(raw[:n],start,end)
            except (ValueError,IndexError):rejected+=1
            else:raise AssertionError('truncated LSDA accepted')
        # Change every byte; parser + exact ownership contract must reject all.
        for n in range(len(raw)):
            bad=bytearray(raw);bad[n]^=1
            try:rows,_=lsda(bad,start,end);assert rows==want
            except (ValueError,IndexError,AssertionError):rejected+=1
            else:raise AssertionError('changed ownership accepted')
        for a,n,pad,_ in want:
            if pad:
                assert pad_at(want,a-1)==0 and pad_at(want,a)==pad
                assert pad_at(want,a+n-1)==pad and pad_at(want,a+n)==0
                boundaries+=4
    # Algebraic transcription of the observed 32-bit LEA/unsigned JB branch.
    words=list(range(256))+[(1<<32)+n for n in range(4)]+[(1<<63)+n for n in range(4)]+[(1<<64)-4+n for n in range(4)]
    for w in words:
        low=w&3;skip=((low-2)&0xffffffff)<2 or low==0
        assert (not skip)==(w%4==1)
    print(f'PASS: 2 FDE/LSDA contracts, 7 release sites, 2 snapshot xrefs; {rejected} rejected LSDA controls, {boundaries} half-open boundaries, {len(words)} tagged-word cases')
if __name__=='__main__':
    rec,raw=collect();controls(rec)
    if sys.argv[1:]==['--record']:
        (HERE/'records.json').write_text(json.dumps(rec,indent=2)+'\n', encoding="utf-8");(HERE/'instructions.tsv').write_text(raw, encoding="utf-8")
    else:
        assert not sys.argv[1:]
        assert rec==json.loads((HERE/'records.json').read_text(encoding="utf-8"))
        assert raw==(HERE/'instructions.tsv').read_text(encoding="utf-8")
        print('PASS: exact replay; no tracked files written; no captured code executed')
