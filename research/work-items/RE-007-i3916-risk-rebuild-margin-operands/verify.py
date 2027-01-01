"""Compile and place the two margin bodies; never execute captured instructions."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare, require
from elf_index import sections
from fde_extents import eh_frame_records

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
NODE = ROOT / 'artifacts/node/115/hl-node'
WINDOWS = [('backstop', 0x38b5300, 0x38b54a9), ('maintenance', 0x38b54b0, 0x38b55f3)]
PRIOR = ROOT / 'research/work-items/RE-007-node115-margin-consumers/verify.py'
spec = importlib.util.spec_from_file_location('margin_compiler', PRIOR)
compiler = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compiler)
compiler.BUILD[-1] = str((HERE / 'probe.rs').relative_to(ROOT))

def digest(b):
    return hashlib.sha256(b).hexdigest()

def part(image, s):
    return image[s['offset']:s['offset'] + s['size']]

def build():
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        units = list(compiler.objects(tmp))
    locations = {}
    for rows, secs, names in units:
        for sym in names.values():
            if sym[3] == 'OBJECT' and sym[2] == '24' and sym[6].isdigit():
                locations[sym[-1]] = secs[rows[int(sym[6])]['name']]
    result = []
    for func, start, end in WINDOWS:
        marker = f'16position_summary{len(func)}{func}17h'
        (name, secs, names), = [(n, s, syms) for _, s, syms in units for n in s
                              if n.startswith('.text.') and marker in n]
        code = secs[name]
        sym, = [v for v in names.values() if v[-1] == name[6:]]
        require(int(sym[1], 16) == 0 and int(sym[2]) == len(code) == end-start, 'symbol extent')
        pc, = [off for off, info, a in compiler.relocations(secs['.rela.eh_frame'])
               if names[info >> 32][-1] == name and a == 0 and info & 0xffffffff == 2]
        require(struct.unpack_from('<I', secs['.eh_frame'], pc+4)[0] == len(code), 'source FDE')
        fields = []
        for off, info, addend in compiler.relocations(secs['.rela'+name]):
            symbol = names[info >> 32][-1]
            kind = info & 0xffffffff
            require(addend == -4 and code[off:off+4] == bytes(4), 'RELA input')
            loc = None
            if '10tier_range17h' in symbol:
                role = 'range'
                require(kind == 4, 'range relocation kind')
            elif '13unwrap_failed' in symbol:
                role = 'unwrap'
                require(kind == 9, 'unwrap relocation kind')
            elif '17report_saturation17h' in symbol:
                role = 'report'
                require(kind == 9, 'report relocation kind')
            else:
                require(kind == 2, 'Location relocation kind')
                loc = secs.get(symbol, locations.get(symbol, b''))
                require(len(loc) == 24, 'source Location size')
                line, col = struct.unpack_from('<II', loc, 16)
                if (line, col) == (94, 52): role = 'navigate94'
                elif (line, col) == (95, 51): role = 'navigate95'
                elif (line, col) == (114, 26): role = 'tier_missing'
                elif (line, col) in [(119, 9), (141, 9)]: role = 'saturation'
                else: raise ValueError(f'unrecognized source Location {line}:{col}')
            fields.append(dict(offset=off, width=4, kind=kind, addend=addend,
                               symbol=symbol, role=role, location_hex=loc.hex() if loc else None))
        result.append((code, fields))
    return result

class Image:
    def __init__(self, image):
        require(digest(image) == SHA, 'target digest')
        self.image = image
        self.secs = {s['name']:s for s in sections(image)}
        self.fdes = {f['start']:f for f in eh_frame_records(image)[1]}
        self.dyn = {a:v for a,k,v in compiler.relocations(part(image,self.secs['.rela.dyn'])) if k == 8}
        self.reads = []
        self.scored = False
    def at(self, va, size):
        require(size > 0, 'read size')
        if not self.scored:
            require(not any(va < end and start < va+size for _,start,end in WINDOWS), 'placement read scored body')
        s, = [s for s in self.secs.values() if s['address'] and s['type'] != 8
              and s['address'] <= va and va+size <= s['address']+s['size']]
        pos=s['offset']+va-s['address']
        return self.image[pos:pos+size]
    def witness(self, owner, pc, expected_end, kind):
        f=self.fdes[owner]
        require(f['end'] == expected_end, 'witness FDE')
        code=self.at(owner,expected_end-owner)
        md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
        ins=list(md.disasm(code,owner))
        require(sum(i.size for i in ins)==len(code), 'witness complete decode')
        i,=[i for i in ins if i.address==pc]
        if kind=='direct':
            require(i.mnemonic=='call' and i.bytes[0]==0xe8, 'direct witness')
            dest=i.operands[0].imm
        else:
            require(i.mnemonic==('lea' if kind=='location' else 'call') and 'rip' in i.op_str, 'RIP witness')
            op=i.operands[1] if kind=='location' else i.operands[0]
            dest=i.address+i.size+op.mem.disp
        self.reads.append(dict(owner_fde=f, pc=pc, bytes=i.bytes.hex(), instruction=i.mnemonic+' '+i.op_str, destination=dest))
        return dest
    def locations(self, suffix, line, col):
        d=self.secs['.data.rel.ro'];r=self.secs['.rodata'];out=[]
        for va, ptr in self.dyn.items():
            if d['address']<=va<=d['address']+d['size']-24 and r['address']<=ptr<r['address']+r['size']:
                n,l,c=struct.unpack_from('<QII',self.at(va,24),8)
                if (l,c)==(line,col) and 0<n<500 and self.at(ptr,n).endswith(suffix.encode()):out.append(va)
        return sorted(out)

def bindings(img):
    fold=(0x37c1b60,0x37c1d41)
    out={}
    for role,pc,kind in [('range',0x37c1c31,'direct'),('navigate94',0x37c1d16,'location'),
                         ('navigate95',0x37c1d23,'location'),('tier_missing',0x37c1d32,'location')]:
        out[role]=img.witness(fold[0],pc,fold[1],kind)
    for role,pc in [('unwrap',0x448b92f),('report',0x448b959)]:
        out[role]=img.witness(0x448b800,pc,0x448b967,'indirect')
        require(img.dyn[out[role]] in img.fdes, 'helper target FDE')
    require(img.fdes[out['range']]['end']==0x3cd8292, 'range extent')
    locs={}
    for role,suffix,line,col in [
        ('navigate94','alloc/src/collections/btree/navigate.rs',94,52),
        ('navigate95','alloc/src/collections/btree/navigate.rs',95,51),
        ('tier_missing','l1/src/clearinghouse/margin_table.rs',145,105),
        ('saturation','l1/src/qtys/impl_ntl.rs',26,1)]:
        candidates=img.locations(suffix,line,col)
        require(candidates, 'Location candidates')
        if role=='saturation':
            # Declared inference, not a recovered linker rule. Scored code is still unread.
            out[role]=min(candidates,key=lambda a:abs(a-out['tier_missing']))
            require(sum(abs(a-out['tier_missing'])==abs(out[role]-out['tier_missing']) for a in candidates)==1,'ambiguous nearest pool')
        require(out[role] in candidates, 'Location witness content')
        locs[role]=dict(suffix=suffix,line=line,column=col,candidates=candidates,selected=out[role],
                       status='nearest-pool inference' if role=='saturation' else 'disjoint instruction witness')
    return out,locs

def place(code, fields, start, bound):
    out=bytearray(code)
    for f in fields:
        require(f['kind'] in (2,4,9) and f['addend']==-4 and out[f['offset']:f['offset']+4]==bytes(4),'relocation')
        value=bound[f['role']]+f['addend']-(start+f['offset'])
        struct.pack_into('<i',out,f['offset'],value)
    return bytes(out)

def equal(a,b):
    require(len(a)==len(b) and a==b,'raw mismatch')

def measure():
    img=Image(NODE.read_bytes())
    rejected_preconditions=[]
    for label, action in [('wrong digest', lambda:Image(b'wrong target'))] + [
        ('scored body read '+hex(start), lambda start=start,end=end:img.at(start,end-start))
        for _,start,end in WINDOWS]:
        try:action()
        except ValueError:rejected_preconditions.append(label)
        else:raise ValueError('accepted '+label)
    built=build();require(built==build(),'two-build drift')
    bound,locs=bindings(img)
    placed=[place(code,fields,start,bound) for (code,fields),(_,start,end) in zip(built,WINDOWS)]
    # Placement is now frozen; only here enable scored-body reads.
    img.scored=True
    records=[];blob=bytearray()
    for (name,start,end),(code,fields),body in zip(WINDOWS,built,placed):
        require(img.fdes[start]['end']==end,'target FDE')
        target=img.at(start,end-start);equal(body,target)
        conservative=[f for f in fields if f['role']=='saturation']
        grounded=place(code,[f for f in fields if f['role']!='saturation'],start,bound)
        controls=[]
        for f in fields:
            wrong=bytearray(body);struct.pack_into('<i',wrong,f['offset'],struct.unpack_from('<i',wrong,f['offset'])[0]+8)
            try:equal(bytes(wrong),target)
            except ValueError:controls.append('shift operand '+str(f['offset']))
            else:raise ValueError('accepted shifted operand')
        for label,bad in [('short',body[:-1]),('opcode',bytes([body[0]^1])+body[1:]),('wrong VA',place(code,fields,start+1,bound))]:
            try:equal(bad,target)
            except ValueError:controls.append(label)
            else:raise ValueError('accepted '+label)
        restored=bytearray(body)
        for f in fields:restored[f['offset']:f['offset']+4]=bytes(4)
        equal(bytes(restored),code)
        records.append(dict(function=name,start=start,end=end,fde=img.fdes[start],source_offset=len(blob),
            source_sha256=digest(code),placed_sha256=digest(body),target_sha256=digest(target),
            relocations=[dict(f,destination=bound[f['role']],status='inferred' if f['role']=='saturation' else 'witnessed') for f in fields],
            unplaced=compare(code,target,fields),conservative=compare(grounded,target,conservative),
            inferred_placement=compare(body,target,[]),controls=controls,reversible=True))
        blob.extend(body)
    # Reject every alternate saturated-quantity Location pool, without changing the selected rule.
    alternatives=[]
    for va in locs['saturation']['candidates']:
        if va==bound['saturation']:continue
        changed=dict(bound,saturation=va)
        for (code,fields),(name,start,end) in zip(built,WINDOWS):
            require(place(code,fields,start,changed)!=img.at(start,end-start),'alternate pool accepted')
            alternatives.append(dict(function=name,location=va,rejected=True))
    sources=[HERE/'probe.rs',PRIOR]+[ROOT/f'src/clearinghouse/src/{m}.rs' for m in ['margin_tiers','margin_resolver','margin_user_state','position_summary']]
    version=subprocess.check_output(['rustc','+1.95.0','-Vv'],text=True)
    require('LLVM version: 22.1.2' in version and version.startswith('rustc 1.95.0 '),'compiler')
    return bytes(blob),dict(work_item=HERE.name,target_sha256=SHA,compiler=version,build=compiler.BUILD,
        sources={str(p.relative_to(ROOT)):digest(p.read_bytes()) for p in sources},
        capstone=capstone.__version__,bindings=bound,locations=locs,witnesses=img.reads,
        records=records,alternative_pool_controls=alternatives,precondition_controls=rejected_preconditions,
        limitations=['3 saturation Location operands use an explicit nearest-pool inference',
          'helper bodies and their internal relocations are not reconstructed by this placement',
          'range helper remains unequal extent; reporter uses local stderr',
          'exception metadata, original linking, full component and whole ELF identity remain open'])

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--write',action='store_true');a=p.parse_args()
    body,doc=measure()
    for name,content in [('placed.hex',body.hex()+'\n'),('comparison.json',json.dumps(doc,indent=2, sort_keys=True)+'\n')]:
        if a.write:(HERE/name).write_text(content)
        require((HERE/name).read_text()==content,name+' drift')
    print('748/748 raw-equal bytes after 20 placements: 17 witnessed, 3 inferred; two identical builds')
    print('26 operand/extent/opcode/VA controls and 4 alternate-pool controls rejected; no gates')
