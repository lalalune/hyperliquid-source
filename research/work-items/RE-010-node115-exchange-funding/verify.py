"""RE-010, node #115. Compare cross-user funding with the integrated Rust path."""
import argparse
import collections
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess

from settlement import ROOT, check, interpret
import bole_rate115 as elf

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
HERE = Path(__file__).resolve().parent
WORK = ROOT / "work/exchange115"
ENTRIES = (0x3914040,0x3c6d940,0x436fbd0,0x3d992b0,0x4566c00,0x3d73430,
           0x44770f0,0x4205370,0x45050e0,0x3d6fbe0,0x3d73d00,0x4203d00,0x4206f70,
           0x36eff20,0x3e03bd0,0x4290f90,0x43ba110,0x435e900,0x387b6d0,0x3d75ee0,
           0x36ec440,0x3e72a20,0x3552dd0,0x3656700,0x3907410,
           0x3cd25c0,0x455cb20,0x3ccaf90,0x45547e0,0x3f15db0,0x44831a0,0x4717860,
           0x4717440,0x45927a0,0x3ee6740,0x4717ed0,0x3708fc0,0x3506430)


def digest(data):
    return sha256(data).hexdigest()


def evidence(img):
    def raw(a,n):
        off=img.offset(a)
        return img.blob[off:off+n]
    imports={}
    for slot,name in ((0x64dfb50,b'memcmp'),(0x64df508,b'memcpy'),(0x64df568,b'memmove')):
        (k,a,i), = [(k,a,i) for s,k,a,i in img.relocations() if s==slot]
        off=img.named['.dynsym']['offset']+24*i
        sym=img.named['.dynstr']['offset']+struct.unpack_from('<I',img.blob,off)[0]
        check(k==6 and a==0 and img.blob[sym:sym+len(name)+1]==name+b'\0',"dynamic relocation")
        imports[hex(slot)]=name.decode()
    sections=[]
    for start in ENTRIES:
        a,b=img.exact_fde(start)
        sections.append(dict(start=hex(a),end=hex(b),file_offset=hex(img.offset(a)),
                             body_sha256=digest(raw(a,b-a))))
    calls=[]
    slots={0x2bdfe9e:0x64e78a8,0x3c6da6b:0x64e91f8,0x387b81b:0x64e9160,0x3e04367:0x64e9968}
    for at,dest in [(0x3c6d97e,0x3d9cb20),(0x3c6d9b5,0x3d992b0),
                    (0x3c6da5c,0x436fbd0),(0x3c6da2d,0x4566c00),
                    (0x3c6da6b,0x36eff20),(0x36effd3,0x3e03bd0),(0x3e04367,0x4290f90),
                    (0x4290fd0,0x43ba110),(0x4291091,0x435e900),(0x3c6d9f3,0x387b6d0),
                    (0x387b6e6,0x3d75ee0),(0x387b81b,0x36ec440),(0x36ec4f3,0x3e72a20),
                    (0x387b796,0x3552dd0),(0x3552f96,0x3656700),(0x3d73558,0x3907410),
                    (0x2bdfe9e,0x44770f0),(0x4477171,0x3c6d940),(0x44771f8,0x3d73430),
                    (0x391419a,0x4205370),(0x42054ff,0x45050e0),(0x4477457,0x3d6fbe0),
                    (0x3d6fbff,0x3d73d00),(0x4477541,0x4717ed0),(0x44776b2,0x3708fc0),
                    (0x44774c1,0x4717440),(0x47174b4,0x45927a0),(0x44774f2,0x3ee6740),
                    (0x3709013,0x3506430),(0x44776fd,0x4203d00),(0x4203d2e,0x3cd25c0),(0x4203fdc,0x4206f70),
                    (0x3cd271e,0x455cb20),(0x3ccb0ee,0x45547e0),
                    (0x4204018,0x44831a0),(0x44831b8,0x4717860),
                    (0x4206fe5,0x3ccaf90),(0x4206fed,0x3f15db0)]:
        indirect=at in slots
        op=b'\xff\x15' if indirect else b'\xe8'
        code=raw(at,len(op)+4)
        target=at+len(code)+struct.unpack('<i',code[-4:])[0]
        if indirect:
            check(target==slots[at],"funding slot")
            target=img.relative()[target]
        check(code.startswith(op) and target==dest,"wrong call")
        calls.append(dict(at=hex(at),bytes=code.hex(),caller=hex(img.fde(at)[0]),target=hex(target)))
    return dict(target=TARGET,fdes=sections,calls=calls,imports=imports)


def controls(img,reference):
    result=[]
    # Change the sum, strict comparisons in the pair and tail, the isolated
    # selector, and each signed balance operation separately.
    for addr,old,new in [(0x436fc8e,0x79,0x78),(0x4477247,1,0x29),(0x4477392,0x72,0x76),(0x44773d6,0x73,0x77),
                         (0x4203e96,1,2),(0x4203ea5,0x29,1),(0x4203fa9,0x29,1)]:
        check(img.blob[img.offset(addr)]==old,f"wrong control at {addr:#x}")
        for i,(good,bad) in enumerate(zip(reference,interpret(img,{addr:new})),1):
            if good[1] != bad[1]:
                result.append(dict(at=hex(addr),before=old,after=new,line=i,want=good[1],changed=bad[1]))
                break
        else:
            raise ValueError(f"missed mutation at {addr:#x}")
    at=0x391415d
    check(img.blob[img.offset(at)]==0x84,"active-set branch")
    try:
        next(interpret(img,{at:0x85}))
    except ValueError as exc:
        check(str(exc)=="serial map count","wrong active-set rejection")
        result.append(dict(at=hex(at),before=0x84,after=0x85,line=1,reason=str(exc)))
    else:
        raise ValueError("missed active-set branch mutation")
    # Delay each cutoff by one row. The comparison checks allocation sites
    # because the order may still be correct when using a different sort.
    # Also flip a swap, both deque wrap conditions and the leverage guard.
    for at,old,new,start,reason in [(0x3c6da4f,21,22,633,"sort count"),
                                   (0x3c6d9cc,64,65,677,"sort count"),
                                   (0x43ba1c1,0x48,0x49,633,"flatten bounds"),
                                   (0x4203e6b,0x43,0x42,0,"position slot"),
                                   (0x3f15e3e,0x43,0x42,0,"asset total slot"),
                                   (0x4204004,0x74,0x75,0,"leverage branch"),
                                   (0x3ee6801,0xff,0xfe,0,"lost existing account"),
                                   (0x370908b,0x47,0x4f,0,"touched set"),
                                   (0x447762c,0x84,0x85,2,"address insertion")]:
        check(img.blob[img.offset(at)]==old,f"wrong control at {at:#x}")
        try:
            next(interpret(img,{at:new},start=start))
        except ValueError as exc:
            check(str(exc)==reason,"wrong branch rejection")
            result.append(dict(at=hex(at),before=old,after=new,line=start+1,reason=str(exc)))
        else:
            raise ValueError(f"missed mutation at {at:#x}")
    return result


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--save',action='store_true')
    args=parser.parse_args()
    image=elf.load_image(expected=TARGET)
    record=evidence(image)
    coverage=collections.Counter()
    cases=list(interpret(image,coverage=coverage))
    check(set(coverage)==set(ENTRIES),"missing helper")
    record['entry_visits']={hex(a):n for a,n in sorted(coverage.items())}
    check(len(cases)==757,"case count")
    stale={}
    check(next(interpret(image,stale=stale),None) is None,"stale secondary row returned")
    check(stale==dict(fault="division by zero at 0x44833fd",before=7,after=0,
                      aggregate=1000,cross=76,isolated=124),"unexpected fault state")
    record['stale_leverage_control']=stale
    record['controls']=controls(image,cases)
    print(TARGET, "seventeen independent mutations detected",flush=True)
    WORK.mkdir(parents=True,exist_ok=True)
    paths=[WORK / f'fx.{name}' for name in ('input','target','rust')]
    for i,path in enumerate(paths[:2]):
        path.write_text(''.join(row[i]+'\n' for row in cases), encoding="utf-8")
    lib=WORK/'build'/'release'
    subprocess.run(['cargo','+1.95.0','build','--release','--offline','--locked','--manifest-path',
                    'src/exchange/Cargo.toml','--target-dir',str(lib.parent),'-j','3'],cwd=ROOT,check=True)
    subprocess.run(['rustc','+1.95.0','--edition=2021','-O','-Coverflow-checks=yes','--extern',
                    f'exchange={lib}/libexchange.rlib','-L',f'dependency={lib}/deps',HERE/'compare.rs',
                    '-o',WORK/'fcompare'],cwd=ROOT,check=True)
    with paths[0].open() as src,paths[2].open('w') as out:
        subprocess.run([WORK/'fcompare'],stdin=src,stdout=out,check=True)
    samples=['line\tinput\tinterpreted\trust']
    totals=collections.Counter()
    for i,((line,expected),got) in enumerate(zip(cases,paths[2].read_text(encoding="utf-8").splitlines(),strict=True),1):
        check(got==expected, f"line {i} expected {expected} got {got}")
        pay,saturations,user,asset,n=map(int,got.split()[:5])
        terms=list(map(int,line.split()))
        count_pos=1+terms[0]*3
        totals['restricted_batches']+=terms[count_pos+1]
        totals['accounts']+=terms[count_pos]
        totals['selected_by_mapper']+=terms[count_pos+2]
        totals['long_sort']+=int(terms[count_pos+2]>=21)
        totals['tree']+=int(terms[count_pos+2]>64)
        old_count=count_pos+3+terms[count_pos+2]
        old=terms[old_count+1:old_count+1+terms[old_count]]
        totals['already_touched']+=int(user!=0 and user in old)
        totals['touched_splits']+=int(user!=0 and user not in old and len(old)==11)
        totals['cases']+=1
        totals['records']+=n
        totals['adjustments']+=int(user!=0)
        totals['outer_saturations']+=saturations
        if i in (1,2,3,4,6,12,13,14,19,24,32,634,678,752):
            samples.append('\t'.join((str(i),line,expected,got)))
    record.update(totals=totals,mismatches=0,sha256={p.name:digest(p.read_bytes()) for p in paths})
    for name,payload in [('results.json',json.dumps(record,indent=2)),('samples.tsv','\n'.join(samples))]:
        if args.save:
            (HERE/name).write_text(payload+'\n', encoding="utf-8")
        check((HERE/name).read_text(encoding="utf-8")==payload+'\n',f"{name} changed")
    print(dict(totals),"zero mismatches")


if __name__=='__main__':
    main()
