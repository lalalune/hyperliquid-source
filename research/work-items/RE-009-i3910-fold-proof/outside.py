"""RE-009 #3910. Search disjoint #115 code and data for edges to the six functions."""
import bisect
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile
import numpy as np

P = Path(__file__).resolve().parent
OLD = P.with_name('RE-009-i3910-checkpoint-placement')
if not OLD.exists():
    OLD = Path('research/work-items') / OLD.name
sys.path.insert(0, str(OLD))
from compare import (CALLERS, HI, LO, SHA, TABLES, TARGET, Outside, body, check,
                     dispatchers, i32, one, scans, sha)

CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
CS.detail = True
X = capstone.x86
BLOCK = 1 << 21


def order(roles):
    return ''.join(k[0] for k in sorted(roles,key=roles.get))


def identities(img):
    src = json.loads((OLD / 'object.json').read_text())['functions']
    starts = scans(img, src)
    dispatch, chains = dispatchers(img, src)
    roles = dict(scan={k: starts[k] for k in TABLES},
                 decode={k: one(img.hits(src[k+'_decode'])) for k in TABLES})
    for i, family in enumerate(('extend', 'bridge', 'consumer', 'encode')):
        roles[family] = {k: int(v['chain'][i],16) for k,v in chains.items()}
    check(dispatch == roles['extend'], 'dispatcher identities')
    check({len(body(src[k+'_fold'])) for k in TABLES} == {639}, 'fold length')
    check({len(body(src[k+'_extend'])) for k in TABLES} == {769}, 'dispatch length')
    return roles


def recover(pos, start, data, mode, cand):
    # Decode every possible instruction start before a candidate field.
    # Even decodings that do not begin at a proven boundary survive here.
    result = []
    for i in range(max(pos-14, 0), pos):
        ins = next(CS.disasm(bytes(data[i:i+15]), start+i, count=1), None)
        if ins is None or i+ins.size <= pos:
            continue
        dest = None
        if mode == 'abs':
            if ins.imm_offset+i == pos and ins.imm_size in (4,8):
                dest = next((op.imm for op in ins.operands if op.type==X.X86_OP_IMM),None)
            elif ins.disp_offset+i == pos and ins.disp_size in (4,8):
                dest = next((op.mem.disp for op in ins.operands if op.type==X.X86_OP_MEM
                             and not op.mem.base and not op.mem.index), None)
        else:
            if ins.imm_offset+i == pos and ins.group(capstone.CS_GRP_BRANCH_RELATIVE):
                dest = next((op.imm for op in ins.operands if op.type == X.X86_OP_IMM),None)
            if ins.disp_offset+i == pos and ins.disp_size == 4:
                dest = next((start+i+ins.size+op.mem.disp for op in ins.operands
                             if op.type==X.X86_OP_MEM and op.mem.base in (X.X86_REG_RIP,X.X86_REG_EIP)),None)
        if dest is not None and any(lo<=dest<hi for lo,hi in cand):
            result.append((hex(start+i),ins.mnemonic+' '+ins.op_str,hex(dest)))
    return result


def executable(name, base, data, ranges, controls):
    # All sliding four-byte fields, including unaligned ones. The displacement
    # may have an immediate operand after it. Conservatively allow 0..8 bytes.
    possible = ranges + controls
    counts, summary, decoded = Counter(), hashlib.sha256(), []
    lo,hi=min(a for a,b in possible),max(b for a,b in possible)
    words = np.ndarray((len(data)-3,),dtype='<i4',buffer=data,strides=(1,))
    for i in range(0, len(words), BLOCK):
        part = words[i:i+BLOCK]
        for mode, vals, extra in [('rel', part+np.arange(base+i+4,base+i+4+len(part),dtype=np.int32),8),
                                  ('abs', part,0)]:
            ix = np.flatnonzero((vals>=lo-extra)&(vals<hi))
            w = vals[ix]
            ok = np.zeros(len(w),dtype=np.bool_)
            for a,b in possible:
                ok |= (w>=a-extra)&(w<b)
            for j in ix[ok].tolist():
                pos = i+j
                counts[mode]+=1
                summary.update(f'{mode} {base+pos:x} {int(vals[j]):x}\n'.encode())
                decoded.extend(recover(pos,base,data,mode,possible))
    # Short forward/backward jumps and XBEGIN rel16.
    for a,b in possible:
        for width,fmt,margin in [(1,'b',128),(2,'h',32768)]:
            lower = max(a-margin-width-base,0)
            upper = min(b+margin-base,len(data)-width+1)
            if lower >= upper:
                continue
            if width==1:
                positions = (m.start()+1 for m in re.finditer(rb'[\x70-\x7f\xe0-\xe3\xeb]',
                             data[max(0,lower-1):upper]))
                positions = (q+max(0,lower-1) for q in positions)
            else:
                positions = (m.end()+max(0,lower-2) for m in re.finditer(rb'\xc7\xf8',
                             data[max(0,lower-2):upper]))
            for pos in positions:
                if pos+width<=len(data) and a <= base+pos+width+struct.unpack_from('<'+fmt,data,pos)[0] < b:
                    counts['rel'+str(width*8)] += 1
                    decoded.extend(recover(pos,base,data,'rel',possible))
    return dict(va=hex(base),bytes=len(data),counts=counts,candidate_sha256=summary.hexdigest(),
                decoded=sorted(set(decoded)))



def tables_at_any_depth(d, base, ranges, anchors, text):
    """Test every word at a nonnegative multiple of 4 from every base.

    If A + d[j] falls in [lo,hi), then A lies in [lo-d[j],hi-d[j]).
    For position j only bases through j of the same residue mod 4 can
    describe a table. A preceding word whose value would be outside
    .text for *every* possible base separates j from earlier bases.
    """
    first_pc, last_pc = text
    pairs = Counter()
    exact = Counter()
    materialized = []
    for first in range(4):
        values = d[first::4].astype(np.int64)
        bases = [a-base for a in anchors if base<=a<base+len(d) and (a-base)%4==first]
        if not bases:
            continue
        positions = np.arange(first,len(d),4,dtype=np.int64)
        possible = (values>=first_pc-base-len(d)+1)&(values<last_pc-base)
        earliest = np.maximum.accumulate(np.where(possible,-1,positions))+1
        for lo,hi in ranges:
            lower, upper = lo-base-values, hi-base-values
            for n in np.flatnonzero((lower<=positions)&(upper>0)).tolist():
                j = int(positions[n])
                left = bisect.bisect_left(bases,int(lower[n]))
                right = bisect.bisect_left(bases,min(j+1,int(upper[n])))
                pairs[hex(lo)] += right-left
                cut = bisect.bisect_left(bases,int(earliest[n]),left,right)
                for x in bases[cut:right]:
                    entries = d[x:j+1:4]
                    if int(entries.min())>=first_pc-base-x and int(entries.max())<last_pc-base-x:
                        exact[hex(lo)] += 1
                        materialized.append(dict(base=hex(base+x),word=hex(base+j),
                                                 result=hex(base+x+int(d[j]))))
    return dict(pairs=pairs,contiguous=exact,references=materialized)


def words(name,base,data,ranges,anchors,text):
    d = np.ndarray((len(data)-3,),dtype='<i4',buffer=data,strides=(1,))
    va = np.arange(base,base+len(d),dtype=np.int32)
    results = []
    for tag,v in [('image',d),('section',d+base),('field',d+va)]:
        for a,b in ranges:
            for i in np.flatnonzero((v>=a)&(v<b)).tolist():
                row = dict(kind=tag,word=hex(base+i),result=hex(int(v[i])),base=hex(int(v[i])-int(d[i])))
                bidx=bisect.bisect_right(anchors,base+i)
                row['previous_anchor']=hex(anchors[bidx-1])
                row['next_anchor']=hex(anchors[bidx])
                row['uses_materialized_base']=int(row['base'],16) in anchors
                results.append(row)
    # Every statically materialized candidate base. Test consecutive valid
    # signed .text offsets from that base up to 256 words.
    lo,hi = text
    probes,templates,maximum,referenced=0,0,0,[]
    for loc in anchors:
        if not base<=loc<base+len(d):
            continue
        probes+=1
        n=0
        for i in range(loc-base,min(loc-base+256*4,len(d)),4):
            v=loc+int(d[i])
            if not lo<=v<hi:
                break
            if any(a<=v<b for a,b in ranges):
                referenced.append(dict(word=hex(base+i),result=hex(v),base=hex(loc)))
            n+=1
        maximum=max(n,maximum)
        templates+=n
    all_tables = tables_at_any_depth(d,base,ranges,anchors,text)
    check(not all_tables['references'],'new table at arbitrary depth')
    return dict(va=hex(base),bytes=len(data),words=results,anchors=probes,table_entries=templates,
                unbounded=all_tables,
                max_entries=maximum,anchored_references=referenced)



def classify(img, report, ranges):
    raw = report.pop('decoded')
    overlaps, boundaries, internal = [], [], []
    owners = {}
    for row in raw:
        addr, name, dest = row
        pc, to = int(addr,16), int(dest,16)
        if any(lo<=pc<hi and lo<=to<hi for lo,hi in ranges):
            internal.append(row)
            continue
        owner = img.order[bisect.bisect_right(img.order,pc)-1]
        if owner not in owners:
            owners[owner] = list(img.code(owner))
        ins = one(i for i in owners[owner] if i.address<=pc<i.address+i.size)
        if ins.address == pc:
            boundaries.append(row)
        else:
            overlaps.append(dict(candidate=row, start=hex(owner), covering_pc=hex(ins.address),
                                 covering=ins.mnemonic+' '+ins.op_str, raw=ins.bytes.hex()))
    report.update(internal_decodings=len(internal), external=boundaries, overlapping=overlaps,
                  decoded_count=len(raw))
    check({int(row[0],16) for row in boundaries} == set(CALLERS.values()),
          'new candidate on a disjoint instruction boundary')


def table_control(img, report, anchors, code_span):
    # Five .rodata-start-relative coincidences instead have an actual
    # register base materialized by a disjoint jump table.
    a = 0x7c11c0
    code = list(img.code(0x40dc9d0))
    begin = one(i for i,x in enumerate(code) if x.address==0x40dcc02)
    sequence = code[begin:begin+4]
    check([x.mnemonic for x in sequence]==['lea','movsxd','add','jmp'], 'jump table idiom')
    load = sequence[0]
    check(load.address+load.size+i32(bytes(load.bytes),3)==a, 'materialized table base')
    check([x.op_str for x in sequence[1:]]==['rax, dword ptr [rcx + rax*4]', 'rax, rcx','rax'],
          'jump table use')
    entries = []
    for i in range(5):
        at = a+4*i
        disp = i32(img.at(at,4,'.rodata'))
        entry = a+disp
        check(entry in {x.address for x in code}, 'jump table destination')
        entries.append(dict(word=hex(at), target=hex(entry)))
    check({x['word'] for x in entries} == {x['word'] for x in report['words'] if x['kind']=='section'},
          'different section candidates')
    buf=img.sections['.rodata']
    words=np.ndarray((len(buf)-3,),dtype='<i4',buffer=buf,strides=(1,))
    spans=[(int(r['target'],16),int(r['target'],16)+1) for r in entries]
    hits=tables_at_any_depth(words,img.base['.rodata'],spans,anchors,code_span)
    actual={(r['word'],r['result']) for r in hits['references'] if r['base']==hex(a)}
    check(actual=={(r['word'],r['target']) for r in entries}, 'missing table positives')
    return dict(base=hex(a),load_pc=hex(load.address),load_register='rcx',entries=entries,
                unbounded_control_positives=len(actual))

def audit(elf):
    img = Outside(elf)
    check(img.hidden == [(LO,HI),(0x125b3c8,0x125b644)], 'hidden group')
    check('.gcc_except_table' not in img.sections,'LSDA')
    for name,(a,b) in zip(['.text','.eh_frame'],img.hidden,strict=True):
        i=a-img.base[name]
        check(img.sections[name][i:i+b-a]==b'\xcc'*(b-a),'erasure')
    roles = identities(img)
    ranges = [(a,a+639) for a in img.group[-3:]] + [(a,a+769) for a in roles['extend'].values()]
    controls = [(a,a+1) for a in img.group[:4]]
    def relevant(va):
        return any(a<=va<b for a,b in ranges)
    symbols = [s.name for s in elf.get_section_by_name('.dynsym').iter_symbols() if relevant(s['st_value'])]
    reloc = []
    kinds=Counter()
    for section in elf.iter_sections():
        if section['sh_type']=='SHT_RELA':
            for addr, info, addend in struct.iter_unpack('<QQq',section.data()):
                kinds[info&0xffffffff]+=1
                if relevant(addend):
                    reloc.append([hex(addr),info&0xffffffff,hex(addend)])
    code={}
    anchors=set(img.dyn.values())
    data={}
    code_span=(img.base['.text'],img.base['.text']+len(img.sections['.text']))
    for section in elf.iter_sections():
        if section['sh_flags'] & 6 != 6 or section['sh_size'] < 4:
            continue
        name=section.name
        buf=img.sections[name] if name in img.sections else section.data()
        base=section['sh_addr']
        code[name]=executable(name,base,buf,ranges,controls)
        for m in re.finditer(rb'\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]',buf):
            if m.end()+4<=len(buf):
                anchors.add(base+m.end()+4+i32(buf,m.end()))
    for name in ('.rodata','.data.rel.ro','.init_array','.fini_array','.tdata','.data','.got','.got.plt'):
        section=elf.get_section_by_name(name)
        data[name]=words(name,section['sh_addr'],section.data(),ranges,sorted(anchors),code_span)
    decoded=code['.text']['decoded']
    for pc,(dest,_) in zip(CALLERS.values(),controls,strict=True):
        check((hex(pc),'call '+hex(dest),hex(dest)) in decoded,'missing positive control')
    classify(img,code['.text'],ranges)
    control=table_control(img,data['.rodata'],sorted(anchors),code_span)
    check(not symbols and not reloc and not any(x['anchored_references'] for x in data.values()),
          'new data evidence')
    check(not any(x.get('decoded',[]) for x in code.values()),'new non-text edge')
    return dict(table_control=control,target=SHA,unavailable=[[hex(a),hex(b)] for a,b in img.hidden],
                roles={tag:{k:hex(v) for k,v in vals.items()} for tag,vals in roles.items()},
                orders={tag:order(vals) for tag,vals in roles.items()},
                ranges=[[hex(a),hex(b)] for a,b in ranges],controls=[hex(a) for a,b in controls],
                dynamic_symbols=symbols,relocation_counts=kinds,relocation_addends=reloc,code=code,data=data)


def main():
    check(sha(TARGET.read_bytes())==SHA,'node digest')
    with TARGET.open('rb') as f:
        result=audit(ELFFile(f))
    print(json.dumps(result,indent=2,sort_keys=True))


if __name__=='__main__':
    main()
