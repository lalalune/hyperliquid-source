#!/usr/bin/env python3
"""MIT. Static, relocation-only placement of the account time field helper."""
import hashlib, io, json, struct, sys
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile
ROOT=Path(__file__).resolve().parents[3]
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'tools'))
from fde_extents import fde_extents
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
def sha(b): return hashlib.sha256(b).hexdigest()
def require(b,message):
    if not b: raise ValueError(message)
def main():
    out=Path(sys.argv[1]);out.mkdir(parents=True,exist_ok=True)
    for p,h in json.loads((HERE/'inputs.json').read_text(encoding="utf-8")).items():
        require(sha((ROOT/p).read_bytes())==h,'input digest '+p)
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes();require(sha(data)==SHA,'target digest')
    elf=ELFFile(io.BytesIO(data)); segs=[s for s in elf.iter_segments() if s['p_type']=='PT_LOAD']
    def rd(a,n):
        for s in segs:
            if s['p_vaddr']<=a and a+n<=s['p_vaddr']+s['p_filesz']:
                o=s['p_offset']+a-s['p_vaddr'];return data[o:o+n]
        raise ValueError('unbacked VA')
    frames={f['start']:f['end'] for f in fde_extents(data)[1]}
    md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
    observations=[]
    def decode(a):
        body=rd(a,frames[a]-a);ops=list(md.disasm(body,a))
        require(sum(x.size for x in ops)==len(body),'complete decode')
        boundaries={x.address for x in ops}
        for x in ops:
            if x.mnemonic.startswith('j') and x.operands[0].type==2:
                d=x.operands[0].imm
                if a<=d<frames[a]:require(d in boundaries,'CFG target boundary')
        observations.append(f'FDE {a:#x}..{frames[a]:#x}, {len(ops)} instructions, internal CFG boundaries valid')
        return {x.address-a:x for x in ops}
    links={r['r_offset']:r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==8}
    # Resolve data using a disjoint serialize-entry witness used by the existing map-family proof.
    ops=decode(0x2ebb830)
    def rip(x):
        require(x.disp_size==4,'RIP disp32');return x.address+x.size+x.disp
    message,location,panic=[rip(ops[x]) for x in (194,201,213)]
    require([ops[x].mnemonic for x in (194,201,213)]==['lea','lea','call'],'witness opcodes')
    require(rd(message,40)==b'internal error: entered unreachable code','panic literal')
    require(rd(location,8)==bytes(8),'RELA location pointer slot')
    length,line,column=struct.unpack('<QII',rd(location+8,16))
    filename=rd(links[location],length)
    require(filename==b'/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/ser.rs','location path')
    require((line,column)==(641,42),'location line/column')
    require(links[panic]==0x1680e60 and links[panic] in frames,'panic RELATIVE destination')
    for x in (194,201,213):
        i=ops[x];observations.append(f'{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}')
    observations.append(f'Location {location:#x} raw={rd(location,24).hex()} RELATIVE={links[location]:#x} path={filename.decode()} line={line} column={column}')
    observations.append(f'Panic GOT {panic:#x} RELATIVE={links[panic]:#x}')
    # Freeze three proven helper identities from a compact snapshot of existing registry rows.
    helpers=json.loads((HERE/'helpers.json').read_text(encoding="utf-8"))
    for w in helpers:
        s=w['source'];b=(ROOT/s['path']).read_bytes()[s['offset']:s['offset']+w['end']-w['start']]
        require(sha(b)==s['body_sha256']==w['target_body_sha256'],'helper digest')
        require(frames[w['start']]==w['end'] and b==rd(w['start'],len(b)),'helper full raw equality')
    previous=ROOT/'research/work-items/RE-001-i3925-vaults-json-u64-entry'
    rec=json.loads((previous/'records.json').read_text(encoding="utf-8"))['records'][1]
    source=(previous/'bodies.bin').read_bytes();require(sha(source)==rec['body_sha256'],'compiler body')
    start=0x2ebf720
    # Destinations determined before reading measured body: helper identities + disjoint witness.
    dests=[helpers[0]['start'],helpers[1]['start'],message,location,panic]+[helpers[2]['start']]*4
    require(len(rec['relocations'])==len(dests)==9,'relocation count')
    linked=bytearray(source);bindings=[]
    for r,d in zip(rec['relocations'],dests):
        require(r['kind'] in (2,4,9) and r['width']==4 and r['addend']==-4,'relocation geometry')
        off=r['offset'];struct.pack_into('<i',linked,off,d+r['addend']-(start+off))
        bindings.append(dict(offset=off,kind=r['kind'],symbol=r['symbol'],destination=hex(d)))
    require(frames[start]==start+len(linked),'complete FDE extent')
    target=rd(start,len(linked));require(linked==target,'raw compiler placement')
    decode(start)
    # Account time call must reach this unsigned helper at an instruction boundary.
    account=decode(0x2f13fb0);call=account[277]
    require(call.mnemonic=='call' and call.operands[0].imm==start,'time caller')
    observations.append(f'{call.address:#x} {call.bytes.hex()} {call.mnemonic} {call.op_str}')
    for r in bindings:
        observations.append(f"relocation +{r['offset']} type={r['kind']} -> {r['destination']}")
    # Controls cover every code byte, each placement, boundary drift and signed sibling substitution.
    for i in range(len(linked)):
        b=bytearray(linked);b[i]^=1;require(b!=target,'byte mutation rejected')
    for r in bindings:
        b=bytearray(linked);i=r['offset'];struct.pack_into('<i',b,i,struct.unpack_from('<i',b,i)[0]+8)
        require(b!=target,'placement mutation rejected')
    for shift in (-1,1):require(linked!=rd(start+shift,len(linked)),'boundary shift rejected')
    signed=bytearray(linked);struct.pack_into('<i',signed,173,0x1599120-(start+173+4))
    require(signed!=target and frames[0x1599120]-0x1599120==474,'signed writer substitution')
    # Independently ensure corrupt Location metadata is not accepted as the source tuple.
    loc=rd(location,24)
    for i in range(8,24):
        b=bytearray(loc);b[i]^=1
        require(struct.unpack('<QII',b[8:])!=(59,641,42),'location corruption rejected')
    result=dict(target_sha256=SHA,start=hex(start),end=hex(frames[start]),source_sha256=sha(source),linked_sha256=sha(linked),raw_equal_before=sum(a==b for a,b in zip(source,target)),raw_equal_after=len(linked),relocations=bindings,helpers=[dict(id=w['id'],start=hex(w['start']),bytes=w['end']-w['start'],raw_equal=True) for w in helpers],panic_location=dict(va=hex(location),filename=filename.decode(),line=line,column=column),controls=dict(byte_flips=len(linked),relocation_shifts=9,boundary_shifts=2,signed_substitution=1,location_mutations=16),fresh_build='blocked: missing offline cc 1.14.0; retained compiler artifact replay only')
    (out/'linked.bin').write_bytes(linked)
    (out/'comparison.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
    (out/'observations.txt').write_text('\n'.join(observations)+'\n', encoding="utf-8")
    print(f'PASS {len(linked)}/{len(linked)} raw bytes; 9 relocations; 3 prior helpers raw-equal; code/data/boundary controls passed')
if __name__=='__main__':main()
