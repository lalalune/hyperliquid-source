#!/usr/bin/env python3
"""File-offset partition of node #115. No byte registry or catalogue is written."""
import argparse
from bisect import bisect_right
from collections import Counter, defaultdict
from io import BytesIO
import lzma
import json
import mmap
from pathlib import Path
import struct
import sys
from replay import DIGEST, HERE, TARGET, WORK, VERNEED, encoded, save, sha

sys.path.insert(0, str(Path("tools").resolve()))
from byte_progress import loads_evidence

DATA = WORK / 'RE-002-node115-data-objects'
SKIP = ('.text','.eh_frame','.eh_frame_hdr','.gcc_except_table')
MAIN = ('.rodata','.data.rel.ro','.data')


def check(ok, message):
    if not ok:
        raise ValueError(message)


def sections(node):
    offset, entsize, count, strings = struct.unpack_from('<Q 10x HHH',node,40)
    check((entsize,count,strings)==(64,33,32) and offset+count*entsize==len(node),'section headers')
    raw = [struct.unpack_from('<II4QIIQQ',node,offset+i*entsize) for i in range(count)]
    start = raw[strings][4]
    out = {}
    for name,kind,flags,va,off,n,*_ in raw[1:]:
        text = node[start+name:node.find(b'\0',start+name)].decode()
        check(text not in out and (kind==8 or off+n<=len(node)), 'section extent')
        out[text] = (va,off,n,kind)
    return out


def published(path):
    # The baseline already split the data coverage out of byte-coverage.json.
    ranges = {}
    for w in json.loads(path.read_bytes())['data_windows']:
        key = w['section'],w['start'],w['bytes'],w['target_body_sha256']
        check(w['raw_equal'] and key not in ranges, 'published normalized or duplicate range')
        ranges[key] = w['id']
    return ranges


def windows(root, node, secs, summary):
    old = published(root/'research/catalogue/data-coverage.json')
    reg = root/'research/data-windows.json'
    table = loads_evidence(reg.read_bytes())
    check(table['targets']['node115']['sha256']==DIGEST,'data target')
    remaining = {}
    for path in [reg]+[root/p for p in table['shards']]:
        for w in loads_evidence(path.read_bytes())['data_windows']:
            key = w['id']
            check(key not in remaining and w['target']=='node115','duplicate id')
            name,a,n = w['section'],w['address'],w['size']
            va,off,length,kind = secs[name]
            loc = off+a-va
            check(kind!=8 and 0<n and va<=a and a+n<=va+length,'window bounds')
            digest = sha(node[loc:loc+n])
            check(w['target_body_sha256']==w['source']['body_sha256']==digest,'window target')
            remaining[key] = name,a,n,digest
    baseline = set(old)
    prior_end = 0
    by = defaultdict(list)
    recovered = []
    for key,extent in sorted(remaining.items(),key=lambda kv:kv[1][1]):
        name,a,n,digest = extent
        check(a>=prior_end,'registry overlap')
        prior_end=a+n
        if extent not in baseline:
            status='pending'
        elif old[extent]!=key:
            status='restored'
            recovered.append(f'{a:#x}\t{n}\t{old[extent]}\t{key}\n')
        else:
            status='published'
        by[name].append((a,a+n,status,key))
    check(baseline<=set(remaining.values()),'published extent lost')
    check(''.join(recovered)==(HERE/'restored.tsv').read_text(), 'different restoration')
    summary['comparison_windows'] = dict(published=len(old)-len(recovered),
                                          restored=len(recovered),pending=len(remaining)-len(old))
    return by


def span_list():
    spans = []
    for line in lzma.open(DATA/'equal-ranges.tsv.xz','rt'):
        a,n,*_=line.split('\t')
        spans.append((int(a,16),int(a,16)+int(n)))
    merged=[]
    for a,b in sorted(spans):
        if merged and merged[-1][1]>=a:
            merged[-1]=(merged[-1][0],max(merged[-1][1],b))
        else:
            merged.append((a,b))
    return merged


def object_gaps(secs, by, summary):
    # Subdivide only unregistered bytes. Preserve object kind and original owner leads.
    equal=span_list()
    categories=defaultdict(Counter)
    k=0
    objects=iter(lzma.open(DATA/'objects.tsv.xz','rt'))
    for name in MAIN:
        va,off,n,_ = secs[name]
        pending = iter(by[name])
        current = next(pending,None)
        pos = va
        while pos<va+n:
            address,size,kind,_,owner=next(objects).rstrip('\n').split('\t')
            end=pos+int(size)
            check(pos==int(address,16) and pos<end<=va+n,'object partition')
            metric = categories[name+' '+kind]
            metric['objects'] += 1
            metric['bytes'] += int(size)
            compared = 0
            while pos<end:
                if current and pos>=current[1]:
                    current=next(pending,None)
                    continue
                if current and current[0]<=pos:
                    compared += min(end,current[1])-pos
                    pos=min(end,current[1])
                    continue
                stop=min(end,current[0]) if current else end
                while k<len(equal) and equal[k][1]<=pos:
                    k+=1
                flag='unpaired-object'
                if k<len(equal):
                    left,right=equal[k]
                    if left<=pos:
                        flag='prior-normalized'
                        stop=min(stop,right)
                    else:
                        stop=min(stop,left)
                yield off+pos-va,stop-pos,name,flag,f'{address} {kind} | {owner}'
                pos=stop
            metric['completely_covered_objects'] += compared==int(size)
            metric['covered_bytes'] += compared
    summary['object_coverage_after_restoration'] = categories
    check(next(objects,None) is None,'unused objects')


def rela_gaps(node,secs,by):
    ranges = by['.rela.dyn']
    starts = [x[0] for x in ranges]
    va,off,n,_=secs['.rela.dyn']
    def section(x):
        return next(s for s in ('.init_array','.fini_array','.data.rel.ro','.got','.data',
                                '.text','.rodata','.bss') if secs[s][0]<=x<secs[s][0]+secs[s][2])
    for j in range(0,n,24):
        slot,info,dest=struct.unpack_from('<QQq',node,off+j)
        place=section(slot)
        if place=='.got':
            base,start,_,_=secs[place]
            check(node[start+slot-base:start+slot-base+8]==bytes(8),'GOT file word')
            t=info&0xffffffff
            role=section(dest) if t==8 else {6:'GLOB_DAT',18:'TPOFF64'}[t]+f' symbol {info>>32}'
            yield start+slot-base,8,place,'loader-slot',f'RELA {va+j:x} {role}'
        i=bisect_right(starts,va+j)-1
        if i>=0 and va+j<ranges[i][1]:
            continue
        check(info==8,'unexpected unregistered relocation type')
        yield off+j,24,'.rela.dyn','unlinked-relative',f'{place} {slot:x} -> {section(dest)} {dest:x}'


def run(node,root,emit):
    check(len(node)==105896032 and sha(node)==DIGEST,'node #115 identity')
    secs=sections(node)
    summary={'target_sha256':DIGEST, 'input_sha256':{str(p):sha(p.read_bytes()) for p in
             (DATA/'objects.tsv.xz',DATA/'equal-ranges.tsv.xz',VERNEED)}}
    by=windows(root,node,secs,summary)
    ranges=[]
    for name,(va,off,n,kind) in secs.items():
        if kind==8 or n==0:
            continue
        for a,b,category,key in by[name]:
            ranges.append((off+a-va,b-a,name,category,key))
        if name in SKIP:
            ranges.append((off,n,name,'excluded','code' if name=='.text' else 'unwind'))
        if name in ('.init','.fini','.plt'):
            ranges.append((off,n,name,'prior-CRT','CRT tail hash verified in replay.py'))
        if name in ('.init_array','.fini_array'):
            check(node[off:off+n]==bytes(n),'array file slots')
            ranges.append((off,n,name,'loader-slot','zero RELATIVE slots, startup RELA prefix registered'))
        if name=='.gnu.version_r':
            ranges.append((off,n,name,'prior-w46','rebuilt.bin'))
        if name=='.note.gnu.build-id':
            ranges.append((off+16,n-16,name,'link-digest','complete link needed for GNU build ID'))
        if name=='.comment':
            ranges.append((off,n,name,'compiler-stamps','four known compiler stamps, no integrated link'))
        if name=='.tdata':
            ranges.append((off,n,name,'TLS-separate','see #11363 B, absent from baseline data registry'))
    for r in json.loads((HERE/'proof.json').read_bytes())['ranges']:
        off,n=r['file_offset'],r['size']
        check(sha(node[off:off+n])==r['sha256'],'layout range')
        ranges.append((off,n,r['section'],'layout-model',f'layout.bin+{r["source_offset"]}'))
    ranges.extend(object_gaps(secs,by,summary))
    ranges.extend(rela_gaps(node,secs,by))
    totals=Counter()
    breakdown=defaultdict(Counter)
    raw=BytesIO()
    raw.write(b'file_offset_hex\tbytes\tsection\tstatus\twindow_or_reason\n')
    pos=0
    for off,n,name,category,reason in sorted(ranges):
        check(pos==off and n>0,f'overlap or gap at {pos:#x} before {off:#x} {name}')
        raw.write(f'{off:x}\t{n}\t{name}\t{category}\t{reason}\n'.encode())
        pos+=n
        totals[category]+=n
        breakdown[name][category]+=n
    check(pos==len(node),'file tail')
    summary.update(file_bytes=pos,ranges=len(ranges),bytes_by_status=totals,sections=breakdown,
                   issue_bytes=pos-totals['excluded'],ledger_sha256=sha(raw.getvalue()))
    save('summary.json',encoded(summary),emit)
    if emit:
        save('ranges.tsv.xz',lzma.compress(raw.getvalue(),preset=2),True)
    else:
        check(lzma.open(HERE/'ranges.tsv.xz','rb').read()==raw.getvalue(),'ledger mismatch')
    print('issue bytes',summary['issue_bytes'],'ranges',len(ranges),'file bytes',pos)
    print('bytes',json.dumps(totals,sort_keys=True))


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('--base',type=Path,default=Path('.'),help='baseline research registry/catalogue root')
    parser.add_argument('--emit',action='store_true')
    args=parser.parse_args()
    with open(TARGET,'rb') as f,mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ) as node:
        run(node,args.base,args.emit)
