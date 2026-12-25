"""Predict all bindings from disjoint Rust, ELF and data witnesses.

No instruction byte within the nine held-out extents is available here.
"""
import io
import json
import struct
import sys
from collections import defaultdict
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

from compiler import check, digest, word, SPECS, DROP

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
sys.path.insert(0, str(ROOT/'tools'))
from fde_extents import eh_frame_records

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
STARTS = (0x16961b0,0x38b3830,0x38b3ad0,0x4524660,0x4e33ef0,
          0x57c42d0,0x57c4420,0x57c6530,0x1696780)
LENGTHS = tuple(n for _,_,n in SPECS+(DROP,))
CODE = dict(zip(STARTS,LENGTHS,strict=True))
CS = Cs(CS_ARCH_X86, CS_MODE_64)
CS.detail = True


def only(items, why):
    values = list(items)
    check(len(values)==1,(why,values[:5],len(values)))
    return values[0]


def nearest(items, anchor):
    values = sorted(items,key=lambda x:abs(x-anchor))
    check(values and (len(values)==1 or abs(values[0]-anchor)!=abs(values[1]-anchor)),
          ('ambiguous proximity',anchor))
    return values[0]


def parse_image():
    data = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    check(digest(data)==SHA, 'artifact')
    elf = ELFFile(io.BytesIO(data))
    check(elf['e_machine']=='EM_X86_64' and elf.little_endian, 'architecture')
    _, rows = eh_frame_records(data)
    return data, elf, {row['start']:row for row in rows}


def segment_offsets(elf):
    return [(seg['p_vaddr'],seg['p_vaddr']+seg['p_filesz'],seg['p_offset'])
            for seg in elf.iter_segments() if seg['p_type']=='PT_LOAD']


def file_offset(segments, a, n):
    for start,end,offset in segments:
        if start<=a<=a+n<=end:
            return offset+a-start
    raise ValueError(('unmapped',a,n))


def instructions(data, addr):
    ins = list(CS.disasm(data,addr))
    check(sum(i.size for i in ins)==len(data),('incomplete decode',hex(addr)))
    return ins


def instruction_fields(raw,addr,strict=True):
    for i in instructions(raw,addr):
        # Capstone 5 marks the displacement of 66 0f 6f RIP movdqa as 2,
        # although the instruction uses disp32. Verify the operand's raw
        # encoding explicitly with the field's offset and the PC base.
        if i.disp_offset and 'rip' in i.op_str:
            check(word(i.bytes,i.disp_offset)==i.disp,('displacement',hex(i.address)))
            if strict:
                check(i.size-i.disp_offset==4,('trailing immediate',hex(i.address)))
            yield i.address+i.disp_offset,i.address+i.size+i.disp,i
        elif i.bytes[0]==0xe8 and i.imm_size==4:
            yield i.address+i.imm_offset,i.operands[0].imm,i


class Outside:
    def __init__(self, data, elf, frames, extra=None):
        self.held = CODE | (extra or {})
        self.frames = frames
        self.segments = segment_offsets(elf)
        # Redact the entire held-out code before any placement. Restrict
        # every subsequent read to disjoint, mapped file ranges as well.
        self.data = bytearray(data)
        for a,n in self.held.items():
            check(frames[a]['end']==a+n,('extent',hex(a)))
            offset=file_offset(self.segments,a,n)
            self.data[offset:offset+n]=b'\xcc'*n
        self.by_length=defaultdict(list)
        for a,row in frames.items():
            n=row['end']-a
            if all(a+n<=x or x+m<=a for x,m in self.held.items()):
                self.by_length[n].append(a)
        self.sections={}
        for name in ('.got','.plt','.rodata','.data.rel.ro','.data','.bss'):
            sec=elf.get_section_by_name(name)
            self.sections[name]=(sec['sh_addr'],sec['sh_addr']+sec['sh_size'])
        self.dynamic={}
        self.imports={}
        self.slots=defaultdict(list)
        sym=elf.get_section_by_name('.dynsym')
        for table in ('.rela.dyn','.rela.plt'):
            for a,info,b in struct.iter_unpack('<QQq',elf.get_section_by_name(table).data()):
                kind=info & 0xffffffff
                if kind==8:
                    self.dynamic[a]=b
                    if self.in_section(a,'.got'):
                        self.slots[b].append(a)
                elif info>>32 and kind in (1,6,7):
                    self.imports[a]=(kind,sym.get_symbol(info>>32).name)
        self.edges={}
        self.predictions={}
        self.decoded={}

    def hide(self,a,n):
        check(a not in self.held and self.frames[a]['end']==a+n,'additional extent')
        self.by_length[n].remove(a)
        self.held[a]=n
        offset=file_offset(self.segments,a,n)
        self.data[offset:offset+n]=b'\xcc'*n

    def in_section(self,a,name):
        low,high=self.sections[name]
        return low<=a<high

    def read(self,a,n):
        check(all(a+n<=x or x+m<=a for x,m in self.held.items()), ('held-out access',hex(a)))
        offset=file_offset(self.segments,a,n)
        return bytes(self.data[offset:offset+n])

    def refs(self,base):
        if base not in self.decoded:
            data=self.read(base,self.frames[base]['end']-base)
            self.decoded[base]={p:(dest,i) for p,dest,i in instruction_fields(data,base,strict=False)}
        return self.decoded[base]

    def edge(self,base,at):
        dest,i=self.refs(base)[at]
        self.edges[hex(at)]=dict(fde=hex(base),site=hex(i.address),bytes=i.bytes.hex(),
                                 instruction=f'{i.mnemonic} {i.op_str}',destination=hex(dest))
        return dest

    def record(self,role,addr,basis,**details):
        check(role not in self.predictions,('duplicate role',role))
        self.predictions[role]=dict(va=hex(addr),basis=basis,**details)
        return addr

    def find(self,data):
        start,end=self.sections['.rodata']
        haystack=self.read(start,end-start)
        i=haystack.find(data)
        while i>=0:
            yield start+i
            i=haystack.find(data,i+1)


def read_body(s,n):
    path=ROOT/s['path']
    offset=s.get('offset',0)
    if s['encoding']=='hex':
        b=bytes.fromhex(path.read_text())[offset:offset+n]
    else:
        check(s['encoding']=='binary','encoding')
        with path.open('rb') as f:
            f.seek(offset)
            b=f.read(n)
    check(len(b)==n and digest(b)==s['body_sha256'],('producer',str(path)))
    return b


def template_matches(image,record):
    n=record['size']
    body=read_body(record['source'],n)
    spans=[]
    pos=0
    for start,width in sorted(record['fields']):
        check(0<=pos<=start<start+width<=n,'invalid witness mask')
        spans.append((pos,start))
        pos=start+width
    spans.append((pos,n))
    check(any(a<b for a,b in spans),'empty witness')
    # Do not load even the masked operand for the 19-byte guard template.
    for va in image.by_length[n]:
        if all(image.read(va+a,b-a)==body[a:b] for a,b in spans if a<b):
            yield va


def helpers(img):
    src=json.loads((HERE/'witnesses.json').read_text())
    candidates={k:list(template_matches(img,v)) for k,v in src.items()}
    bindings={}

    def use(key,a,rule):
        check(a in candidates[key],('outside candidate set',key,hex(a)))
        calls=sorted(candidates[key])
        bindings[key]=img.record('code.'+key,a,rule,source_id=src[key]['id'],
                                 candidates=[hex(x) for x in calls])

    for role,values in candidates.items():
        if len(values)==1:
            use(role,values[0],'unique registered compiler template at this FDE extent')
    for key in ('evm_owners','core_owners','core_handles'):
        name=key+'_map'
        expected=bindings[key+'_iter']
        found=only((a for a in candidates[name] if img.edge(a,a+0x14)==expected),
                   key+' collector')
        if name not in bindings:
            use(name,found,'first call names the matching vector producer')
        check(bindings[name]==found,'collector conflict')
    ref=img.edge(0x38c40f0,0x38c4133)
    if 'evm_display' not in bindings:
        use('evm_display',ref,'EVM metadata formatter')
    check(bindings['evm_display']==ref,'formatter context')
    for role,origin in (('simd_contains',STARTS[0]),('insertion',STARTS[2]),
                        ('registration_drop',STARTS[0]),('registration_drop_sibling',bindings['dir_arc_release'])):
        if role not in bindings:
            use(role,nearest(candidates[role],origin),'nearest matching helper to its instantiation')
    check(nearest(candidates['insertion'],bindings['driftsort_main'])==bindings['insertion'],
          'sort helper locality')
    unresolved=set(candidates)-set(bindings)
    check(not unresolved,{role:[hex(x) for x in candidates[role][:6]] for role in sorted(unresolved)})
    # Predict the placement of the formerly missing destructor without
    # using any caller instruction. The two adjacent helpers are disjoint.
    a=bindings['registration_drop']
    inner=(img.frames[a]['end']+15)&~15
    check(img.frames[inner]['end']-inner==DROP[2] and
          (img.frames[inner]['end']+15)&~15==bindings['simd_contains'],'owner group')
    bindings['owner_inner_drop']=img.record('code.owner_inner_drop',inner,
        'between registration drop and SIMD helper at the next 16-byte boundary')
    return bindings


def dispatch(img,code):
    slots={}
    for key,addr in code.items():
        if not img.slots[addr]:
            continue
        a=only(img.slots[addr],key+' GOT')
        check(img.read(a,8)==bytes(8),'GOT addend source')
        slots[key]=img.record('got.'+key,a,'unique RELATIVE slot for matched code',
                              callee=hex(addr))
    memcpy=only((a for a,r in img.imports.items() if r==(6,'memcpy') and
                 img.in_section(a,'.got')),'memcpy')
    slots['memcpy']=img.record('got.memcpy',memcpy,'GLOB_DAT memcpy')
    resume=only((a for a,r in img.imports.items() if r==(7,'_Unwind_Resume')),'resume')
    lo,hi=img.sections['.plt']
    stub=only((a for a in range(lo,hi,16) if img.read(a,2)==b'\xff%' and
               a+6+word(img.read(a,6),2)==resume),'resume PLT')
    code['resume']=img.record('code.resume',stub,'JUMP_SLOT _Unwind_Resume',slot=hex(resume))
    static=img.edge(code['core_guard'],code['core_guard']+0x33)
    check(img.in_section(static,'.got') and img.in_section(img.dynamic[static],'.data'),
          'config slot')
    slots['static_config']=img.record('got.static_config',static,
        'core guard and partial action formatter',cell=hex(img.dynamic[static]))
    check(img.edge(0x4e4c690,0x4e4c7a0)==static,'shared config')
    return slots
