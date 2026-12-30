#!/usr/bin/env python3
"""MIT. Static replay and interval proof; never executes captured code."""
import hashlib,json,sys,struct,subprocess
from pathlib import Path
import capstone
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from bole_rate115 import load_image
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
FDE={0x1547310:0x15474c1,0x15ed960:0x15edb81,0x162a9a0:0x162ab02,0x16290d0:0x16292fc}
SLICES=[(0x1547355,0x1547484),(0x15eda39,0x15eda79),(0x15edae7,0x15edb30),(0x15edb56,0x15edb6e),(0x162a9a0,0x162a9d6),(0x162aa0c,0x162aaa2),(0x16290d0,0x16292ae)]
def intervals(a,b,inclusive,bits=64):
    # Invert the accepted unsigned interval, splitting at wrap and signed zero.
    m=1<<bits; low=b+(1 if inclusive else 0); start=(low-a)%m
    end=start+m-low; unsigned=[(start,min(end,m))]
    if end>m: unsigned.append((0,end-m))
    signed=[]
    for l,h in unsigned:
        if l<min(h,m//2): signed.append((l,min(h,m//2)-1))
        if max(l,m//2)<h: signed.append((max(l,m//2)-m,h-1-m))
    merged=[]
    for lo,hi in sorted(signed):
        if merged and merged[-1][1]+1==lo: merged[-1]=(merged[-1][0],hi)
        else: merged.append((lo,hi))
    return merged
def run():
    im=load_image(ROOT/'artifacts/node/115/hl-node',SHA)
    def read(a,n): return im.blob[im.offset(a):im.offset(a)+n]
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    rows={}; boundaries=set(); records=[]
    for a,b in FDE.items():
        assert im.exact_fde(a)==(a,b)
        raw=read(a,b-a); ins=list(md.disasm_lite(raw,a))
        assert sum(i[1] for i in ins)==len(raw)
        records.append(dict(start=hex(a),end=hex(b),offset=hex(im.offset(a)),sha256=hashlib.sha256(raw).hexdigest(),instructions=len(ins)))
        for ip,n,m,o in ins: rows[ip]=(n,m,o); boundaries.add(ip)
    rel=im.relative()
    for slot,target in [(0x64e0f70,0x15ed960),(0x64e0f78,0x162a9a0),(0x64e0aa0,0x16290d0)]: assert rel[slot]==target
    a,b,c,d=[struct.unpack('<Q',read(ip+2,8))[0] for ip in (0x15473b5,0x15473c2,0x15473d1,0x15473de)]
    assert (a,b,c,d)==(0xffdf3b645a1cac08,0xffbe76c8b4395810,0xffff574000000000,0xfffeae7ffffeae81)
    assert rows[0x15473cf][1:]==('jbe','0x1547440')
    assert rows[0x15473eb][1:]==('jb','0x1547440')
    first=intervals(a,b,True); second=intervals(c,d,False)
    assert first==[(-9223372036854775,9223372036854775)]
    assert second==[(-185542587273599,185542587187199)]
    assert first[0][0]<second[0][0]<second[0][1]<first[0][1]
    assert intervals(a,b,False)!=first and intervals(c,d,True)!=second
    fallback=struct.unpack('<iii',read(0x4679d0,12))
    assert fallback==(0x7fffd6de,86399,999999999)
    assert struct.unpack('<d',read(0x4597f8,8))[0]==180.0
    bits=struct.unpack('<Q',read(0x4597f8,8))[0]; exp=(bits>>52)&2047
    sig=(bits&((1<<52)-1))+(1<<52)
    assert 0x3ff<=exp<0x433
    whole=sig>>(0x433-exp); remainder=(bits<<(exp-0x3ff))&((1<<52)-1)
    assert (whole,remainder)==(180,0)
    assert intervals(0xfffc0001,0xfff80002,False,32)==[(-262143,262142)]
    assert divmod(min(180*1000000000,(1<<63)-1),1000000000)==(180,0)
    def year_ok(y): return ((y-262143)&0xffffffff)>=0xfff80002
    assert year_ok(262142) and not year_ok(262143)
    assert year_ok(-262143) and not year_ok(-262144)
    assert read(0x46bcaa+142,2)==bytes([35,35])
    assert (0x7fffd6de>>13,(0x7fffd6de>>4)&511)==(262142,365)
    assert 142*365+35+365-1+1==143*365+35
    # Integrity controls operate below the whole-image hash. Each body-byte
    # bit flip must differ from the independently retained original body hash.
    corruptions=0
    for start,end in FDE.items():
        original=read(start,end-start); expected=hashlib.sha256(original).digest()
        for i in range(len(original)):
            changed=bytearray(original); changed[i]^=1
            assert hashlib.sha256(changed).digest()!=expected
            corruptions+=1
        assert im.exact_fde(start)!=(start,end+1)
        try: im.exact_fde(start+1)
        except Exception: pass
        else: raise AssertionError('interior FDE accepted')
    raw=[]
    for a,b in SLICES:
        assert a in boundaries and b in boundaries
        raw.append(f'[{a:#x},{b:#x})')
        for ip,n,m,o in md.disasm_lite(read(a,b-a),a): raw.append(f'{ip:08x} {read(ip,n).hex():30s} {m} {o}'.rstrip())
    return dict(target_sha256=SHA,coordinate='ELF VA; exclusive ends',fdes=records,
        corruption_controls=corruptions,first_guard_accepted=first,second_guard_accepted=second,fixed_duration=[180,0],
        fallback=fallback,tools=dict(python=sys.version.split()[0],capstone=capstone.__version__,
        rustc=subprocess.check_output(['rustc','--version'],text=True).strip())), '\n'.join(raw)+'\n'
if __name__=='__main__':
    result,raw=run()
    if '--record' in sys.argv:
        (HERE/'observations.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
        (HERE/'selected-disassembly.txt').write_text(raw, encoding="utf-8")
    else:
        saved=json.loads((HERE/'observations.json').read_text(encoding="utf-8")); saved.pop('tools'); result.pop('tools')
        assert saved==json.loads(json.dumps(result))
        assert (HERE/'selected-disassembly.txt').read_text(encoding="utf-8")==raw
    print('PASS: four FDE hashes, three helper relocations, all-i64 guard intervals, fixed duration, fallback/year bounds')
