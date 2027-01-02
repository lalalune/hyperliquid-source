"""Compare both position update ABIs to #115 and check their callers."""
from collections import Counter
import importlib.util
import io
import json
from pathlib import Path
import re
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile


def _strict_all(iterable):
    """strict-all: like all(), but an empty iterable is False, not vacuously True."""
    items = list(iterable)
    return bool(items) and all(items)


HERE = Path(__file__).resolve().parent
BASE = Path('research/work-items')
spec = importlib.util.spec_from_file_location('leg',BASE/'RE-010-node115-exchange-three-bodies/verify.py')
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)
A,B = 0x2bbf970,0x5a0b300
CASES = {
    A: ('compact', 0x2bbfd4c, 981, {0x2bb7270:0x2bb8abb,0x2bb98a0:0x2bb9c8b,0x2c62820:0x2c64039}),
    B: ('full', 0x5a0b6de, 991, {0x548ebd0:0x548ef82,0x55defd0:0x55e0c32,0x55e16d0:0x55e2f2e}),
}
SLOTS = {0x64dfaf8:'div',0x64df508:'copy',0x64e4ea8:'report',0x6487460:'location'}
COUNTS = Counter(div=4,copy=1,report=3,location=3)
md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
md.detail = True


def decode(body,a):
    ins = list(md.disasm(body,a))
    assert ins[-1].address+ins[-1].size==a+len(body)
    return ins


def abi(ins,compact):
    # R8 carries either a scalar or a reference. Trace its initial
    # spill through to the condition after the pool-wide cap.
    mapping = {x.address:(x.mnemonic,x.op_str) for x in ins}
    spill = mapping[ins[0].address+14]
    assert spill==('mov','dword ptr [rsp + 0x34], r8d' if compact else 'qword ptr [rsp + 0x20], r8')
    if compact:
        assert mapping[0x2bbf97e]==('mov','dword ptr [rsp + 0x34], r8d')
        assert mapping[0x2bbfc26]==('or','cl, byte ptr [rsp + 0x34]')
        assert mapping[0x2bbfc2d]==('je','0x2bbfc79')
        assert mapping[0x2bbfc35]==('jb','0x2bbfc12')
    else:
        assert mapping[0x5a0b30e]==('mov','qword ptr [rsp + 0x20], r8')
        assert mapping[0x5a0b485]==('mov','rcx, qword ptr [rsp + 0x20]')
        assert mapping[0x5a0b48a]==('movzx','ecx, byte ptr [rcx + 0xa]')
        assert mapping[0x5a0b48e]==('mov','byte ptr [rsp + 0x18], cl')
        assert mapping[0x5a0b5bb]==('cmp','byte ptr [rsp + 0x18], 0')
        assert mapping[0x5a0b5c0]==('jne','0x5a0b63f')
    assert sum(x.mnemonic=='movabs' and x.op_str.endswith(', 0x5af3107a4000') for x in ins)==4
    assert sum(x.mnemonic=='mov' and x.op_str=='edx, 0xb0' for x in ins)==1


def references(im):
    start,text = im.text_bytes()
    calls = {A:{},B:{}}
    rows = []
    for m in re.finditer(rb'[\xe8\xe9]',text[:-4]):
        i=m.start()
        site=start+i
        dest=site+5+struct.unpack_from('<i',text,i+1)[0]
        if dest not in CASES:
            continue
        p,end=im.fde(site)
        ins=decode(text[p-start:end-start],p)
        k,=[j for j,x in enumerate(ins) if x.address==site]
        assert ins[k].mnemonic=='call' and ins[k].op_str==hex(dest)
        arg,=[x for x in ins[k-15:k] if re.match('r8d?,',x.op_str)]
        if dest==A:
            assert (arg.mnemonic,arg.op_str) in [('xor','r8d, r8d'),('movzx','r8d, byte ptr [rsp + 0x20]')]
        else:
            assert arg.mnemonic=='lea' and arg.op_str.startswith('r8, [rsp + ')
        tag,=[x for x in ins[k+1:k+6] if x.mnemonic=='cmp' and x.op_str.endswith(', 2')]
        assert p not in calls[dest]
        calls[dest][p]=site
        print('caller',*map(hex,(p,site,dest,arg.address,tag.address)),arg.mnemonic,arg.op_str)
        rows.append(dict(parent=p,end=end,site=site,dest=dest,arg=arg.address,tag=tag.address,
                         body_sha256=v.digest(text[p-start:end-start]),
                         sequence=text[arg.address-start:tag.address+tag.size-start].hex()))
    assert _strict_all(calls[a]==case[3] for a,case in CASES.items())
    assert not set(im.relative().values()).intersection(CASES)
    return rows


def role(symbol):
    if symbol=='memcpy':
        return 'copy'
    if '6report17h' in symbol:
        return 'report'
    if 'data.rel.ro' in symbol:
        return 'location'
    assert symbol=='__udivti3'
    return 'div'


def main(left,right):
    assert left.resolve()!=right.resolve()
    print(v.TARGET)
    im=v.load_image(expected=v.TARGET)
    rel=im.relative()
    assert rel[0x64dfaf8]==0x63efec0 and rel[0x64e4ea8]==0x4524e40
    assert im.location(0x6487460,rel)==('l1/src/qtys/mod.rs',835,1)
    slot,=[r for r in im.relocations() if r[0]==0x64df508]
    assert slot[1:3]==(6,0)
    assert ELFFile(io.BytesIO(im.blob)).get_section_by_name('.dynsym').get_symbol(slot[3]).name=='memcpy'
    callers=references(im)
    records=[]
    delta=['owner\tstart\tend\tcomparison\tsource\tprevious\txref\tslots\tlocations\tdecoder\tmap']
    for a,(name,b,expected,sites) in CASES.items():
        assert im.exact_fde(a)==(a,b)
        target=im.blob[im.offset(a):im.offset(a)+b-a]
        ins=decode(target,a)
        abi(ins,a==A)
        # Independently flip a flag offset and reject the other ABI as well.
        altered=bytearray(target)
        test=0x2bbfc26 if a==A else 0x5a0b48a
        field,=[x for x in ins if x.address==test]
        altered[test-a+field.disp_offset]^=1
        for seq,compact in ((ins,a!=A),(decode(bytes(altered),a),a==A)):
            try:
                abi(seq,compact)
            except (KeyError,AssertionError):
                continue
            raise AssertionError('accepted different flag source')
        edges=[(x.address,x.address+x.size+x.disp,x.mnemonic) for x in ins if 'rip' in x.op_str]
        assert Counter(SLOTS[s] for _,s,_ in edges)==COUNTS
        obj=(left/(name+'.o')).read_bytes()
        assert obj==(right/(name+'.o')).read_bytes()
        body,ops=v.function([obj],'6change17h')
        assert len(body)==expected and len(body)!=len(target)
        reloc=[(i,k,add,sym,role(sym)) for i,k,add,sym,_ in ops]
        assert Counter(r[-1] for r in reloc)==COUNTS
        assert _strict_all(k==(2 if label=='location' else 9) and add==-4 for _,k,add,_,label in reloc)
        print(name,hex(a),hex(b),len(target),len(body),'extent mismatch',len(edges),len(ops))
        delta.append('\t'.join(['exchange',hex(a),hex(b),'extent','position update','-',
                       '|'.join(f'from{p:x}:B' for p in sites),'-','assets:6487460','-','-']))
        records.append(dict(start=a,end=b,target_sha256=v.digest(target),object_body=body.hex(),
                       source_body_sha256=v.digest(body),target=target.hex(),references=edges,
                       object_relocations=reloc,comparison='extent-mismatch'))
    members=('\n'.join(delta)+'\n').encode()
    if '--write' in sys.argv:
        (HERE/'delta.tsv').write_bytes(members)
    assert (HERE/'delta.tsv').read_bytes()==members
    print('delta.tsv',v.digest(members))
    data=(json.dumps(dict(sha256=v.TARGET,records=records,callers=callers),indent=1)+'\n').encode()
    path=HERE/'comparison.json'
    if '--write' in sys.argv:
        path.write_bytes(data)
    assert path.read_bytes()==data
    print('comparison.json',v.digest(data))


if __name__=='__main__':
    main(*map(Path,sys.argv[1:3]))
