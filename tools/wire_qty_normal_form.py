#!/usr/bin/env python3
"""RE-001: static certificates for node115 WireQty-associated scalar preparation."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile
from artifacts import ROOT
from elf_index import sections
from fde_extents import fde_extents
from foundation_millis import decode_export

TARGET=ROOT/'artifacts/node/115/hl-node'
PACKET=ROOT/'research/work-items/RE-001-node115-wire-qty-normal-form'
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END=0x41c57f0,0x41c5b83
BODY_SHA='697cfe8a1ab3360ab1777aff851cd9f4f65ba39e47eb842845d075831ac84483'
U32=(1<<32)-1
U64=(1<<64)-1
HMAX=(1<<31)-1
# Actual multiplier instruction, immediate offset, shift instruction, divisor,
# and preshift. Each site is independently confirmed as a native instruction.
HIGH=[(0x41c582c,2,0x41c5836,10,0),(0x41c58d0,3,0x41c58d7,100,0),
      (0x41c5913,3,0x41c591a,1000,0),(0x41c595f,2,0x41c5969,10000,0),
      (0x41c59a9,3,0x41c59b0,100000,5),(0x41c59f8,3,0x41c59ff,1000000,0),
      (0x41c5a3b,3,0x41c5a42,10000000,0),(0x41c5a87,3,0x41c5a8e,100000000,0)]
REM=[(0x41c588f,0x41c5896),(0x41c58db,0x41c58e2),(0x41c591e,0x41c5925),(0x41c596d,0x41c5974)]
SMALL=[(0x41c59b4,0x41c59bb,0x41c59be,21474,0xfe),
       (0x41c5a03,0x41c5a0a,0x41c5a0d,2147,0xfe),
       (0x41c5a46,0x41c5a4d,0x41c5a50,214,0x3e)]
FLAGS=[0x41c5882,0x41c58c0,0x41c5909,0x41c594f,0x41c599b,0x41c59e8,0x41c5a34,0x41c5a7a]
TEST_BRANCHES=[0x41c587d,0x41c58be,0x41c5907,0x41c594d,0x41c5999,0x41c59e6,0x41c5a32,0x41c5a78]
BINDINGS={0x64e95c8:0x5c449c0,0x64df6a0:0x1680c30,0x64df4a0:0x635de30,0x6482050:0x43e2bd}


# One validated identity reader for every fact this module attests.
# Sections, instruction immediates, relocation records, scalar domains
# and the parameter table were each read ad hoc: a non-allocated debug
# section answered VA reads, bool/float/negative spellings slipped
# through the scalar proofs, a duplicate or truncated .rela.dyn was
# folded last-wins or crashed, and limb_relation trusted any mapping
# shaped roughly like parameters(). Everything below goes through the
# exact readers here, so a fact is only attested under the identity it
# claims.
_SHF_ALLOC=2
_SHT_NULL=0
_SHT_RELA=4
_SHT_NOBITS=8


def _exact_packet_path(value, name="output"):
    """Return value as an exact packet directory Path or refuse it.

    generate() used to take its packet directory on trust: the
    Path(...) coercion shape accepts any os.PathLike (whose
    __fspath__ can point anywhere), a tab/newline-bearing string and
    a '..' escape string, and the direct-mkdir shape honours a Path
    subclass with a redirected mkdir and writes into tab-bearing or
    '..' paths -- the evidence packet lands at a fabricated location
    as if it were the packet directory.  Only a concrete pathlib
    Path with clean parts is accepted here, returned unchanged so
    well-formed packets are written byte-for-byte as before;
    anything else is refused with ValueError before any read, mkdir
    or write.
    """
    kind = type(value)
    if kind.__module__ != "pathlib" or kind.__name__ not in (
            "PosixPath", "WindowsPath"):
        raise ValueError(
            "exact packet path refuses %s %s: %r (generate requires a "
            "concrete pathlib Path, not a string, bytes, bool/int or "
            "a PathLike/Path subclass that can redirect the packet)"
            % (name, kind.__name__, value))
    parts = value.parts
    if not parts:
        raise ValueError(
            "exact packet path refuses empty %s: %r" % (name, value))
    for part in parts:
        if part == "..":
            raise ValueError(
                "exact packet path refuses '..' escape in %s: %r"
                % (name, value))
        for ch in part:
            code = ord(ch)
            if code < 0x20 or code == 0x7F or 0xD800 <= code <= 0xDFFF:
                raise ValueError(
                    "exact packet path refuses control/surrogate "
                    "character U+%04X in %s: %r" % (code, name, value))
    return value

def _require(ok, message):
    # A non-bool condition (1, 'false') passed as a checked fact,
    # and a non-str message rode into ValueError unchecked.
    if type(ok) is not bool or type(message) is not str:
        raise ValueError('_require requires exact bool condition and str message')
    if not ok:
        raise ValueError(message)


def _exact(value,name,low,high):
    _require(type(value) is int and low<=value<=high,
             f'{name} must be an exact integer in [{low}, {high}]')
    return value


def _read(secs,data,va,n):
    """Read n bytes at va through its one allocated file-backed mapping."""
    va=_exact(va,'virtual address',0,U64)
    n=_exact(n,'read size',1,len(data))
    rows=[s for s in secs if s['type'] not in (_SHT_NULL,_SHT_NOBITS)
          and s['flags']&_SHF_ALLOC
          and s['address']<=va and va+n<=s['address']+s['size']]
    _require(len(rows)==1,'expected one allocated file-backed mapping')
    s=rows[0];off=s['offset']+va-s['address']
    raw=bytes(data[off:off+n])
    _require(len(raw)==n,'mapped read is truncated')
    return off,raw


def read(data,va,n):
    return _read(sections(data),data,va,n)


def _rela_records(secs,data):
    """The one .rela.dyn, as exact records keyed by slot.

    A duplicate section silently first-won, a missing one raised
    StopIteration, a non-RELA or non-allocated section was read as
    records, a truncated tail crashed in iter_unpack, and duplicate
    slots resolved last-wins in the dict fold.
    """
    rows=[s for s in secs if s['name']=='.rela.dyn']
    _require(len(rows)==1,'expected exactly one .rela.dyn section')
    sec=rows[0]
    _require(bool(sec['type']==_SHT_RELA and sec['flags']&_SHF_ALLOC),
             '.rela.dyn is not an allocated RELA section')
    _require(sec['size']%24==0,'.rela.dyn is not whole RELA records')
    records={}
    for slot,info,addend in struct.iter_unpack(
            '<QQq',data[sec['offset']:sec['offset']+sec['size']]):
        _require(slot%8==0,'relocation slot is not cell-aligned')
        _require(slot not in records,'duplicate relocation slot')
        if info&0xffffffff==8:  # R_X86_64_RELATIVE names its target
            _require(info>>32==0 and addend>=0,
                     'RELATIVE relocation carries a symbol or negative target')
        records[slot]=(info,addend)
    return records


def reciprocal(c,shift,d,maximum):
    """Two-endpoint proof for all n in [0,N], not a sampled input test."""
    c=_exact(c,'multiplier',1,U64)
    shift=_exact(shift,'shift',0,128)
    d=_exact(d,'divisor',1,U64)
    maximum=_exact(maximum,'maximum input',0,U64)
    scale=1<<shift;error=c*d-scale
    if c<=0 or error<0:
        raise ValueError('reciprocal rounds downward')
    q,r=divmod(maximum,d)
    bounds=[q*error+r*c]
    if q:
        bounds.append((q-1)*error+(d-1)*c)
    worst=max(bounds)
    if worst>=scale:
        raise ValueError('reciprocal fails declared domain')
    return {'multiplier':hex(c),'shift':shift,'divisor':d,'maximum_input':maximum,
            'error':error,'extreme_fractional_numerators':bounds,'scale':scale,
            'complete_integer_domain':True}


def _parameters(secs,data):
    high=[]
    for site,offset,shift_site,d,pre in HIGH:
        # The immediate is only the multiplier of the instruction that
        # carries it: mov r8d,imm32 or imul r8,r9/r15,imm32, followed
        # by shr r8,imm8. Reading the bytes without their opcode would
        # attest any instruction that happens to embed the same word.
        prefix=_read(secs,data,site,offset)[1]
        _require(prefix in (b'\x41\xb8',b'\x4d\x69\xc1',b'\x4d\x69\xc7'),
                 'high-limb multiplier instruction changed')
        c=struct.unpack('<I',_read(secs,data,site+offset,4)[1])[0]
        shr=_read(secs,data,shift_site,4)[1]
        _require(shr[:3]==b'\x49\xc1\xe8','high-limb shift instruction changed')
        shift=shr[3]
        _require(0<shift<64,'high-limb shift is outside the u64 domain')
        if pre:
            _require(_read(secs,data,0x41c59a5,4)[1]==b'\x41\xc1\xef'+bytes([pre]),
                     'high-limb preshift changed')
        high.append({'multiplier':c,'shift':shift,'divisor':d,'preshift':pre})
    movabs={}
    for name,site,prefix in (('low_multiplier',0x41c584f,b'\x49\xba'),
                             ('inverse_five',0x41c585f,b'\x49\xbb'),
                             ('divisibility_bound',0x41c5870,b'\x49\xbe')):
        _require(_read(secs,data,site,2)[1]==prefix,
                 f'{name} movabs instruction changed')
        movabs[name]=struct.unpack('<Q',_read(secs,data,site+2,8)[1])[0]
    return {'high':high,**movabs}


def parameters(data):
    return _parameters(sections(data),data)


def _validated_params(params,certificates=False):
    """The parameter table limb_relation may trust, certificates included.

    Any roughly-shaped mapping used to be read field by field: a bool
    multiplier, a negative or 999 preshift, a wrong divisor, extra rows
    and a missing key each produced a result (or a raw
    KeyError/IndexError) instead of a refusal, and n=0 returned
    without looking at the table at all. Shape and domains are always
    checked; the reciprocal/modular certificates only when attesting
    (analyze), because limb_relation is also the counterfactual oracle
    for mutated operands, whose whole point is a table that no longer
    certifies.
    """
    _require(type(params) is dict and set(params)=={
        'high','low_multiplier','inverse_five','divisibility_bound'},
        'parameters must be the exact parameter table')
    high=params['high']
    _require(type(high) is list and len(high)==len(HIGH),
             'parameters must carry the eight high-limb rows')
    rows=[]
    for row,(_,_,_,divisor,preshift) in zip(high,HIGH):
        _require(type(row) is dict and set(row)=={
            'multiplier','shift','divisor','preshift'},
            'high-limb row must be the exact parameter record')
        multiplier=_exact(row['multiplier'],'high-limb multiplier',1,U32)
        shift=_exact(row['shift'],'high-limb shift',1,63)
        _require(row['divisor']==divisor and row['preshift']==preshift,
                 'high-limb divisor/preshift identity changed')
        if certificates:
            reciprocal(multiplier,shift,divisor>>preshift,HMAX>>preshift)
        rows.append({'multiplier':multiplier,'shift':shift,
                     'divisor':divisor,'preshift':preshift})
    low=_exact(params['low_multiplier'],'low multiplier',1,U64)
    inverse=_exact(params['inverse_five'],'inverse of five',0,U64)
    bound=_exact(params['divisibility_bound'],'divisibility bound',0,U64)
    if certificates:
        reciprocal(low,64,10,10*(1<<32)-1)
        _require((inverse*5)&U64==1 and bound==U64//10,
                 'modular divisibility certificate changed')
    return {'high':rows,'low_multiplier':low,'inverse_five':inverse,
            'divisibility_bound':bound}


def divisible_ten(x,inverse,bound):
    """Closed modular predicate extracted from IMUL/ROR/CMP, no CPU interpreter."""
    x=_exact(x,'divisibility input',0,U64)
    inverse=_exact(inverse,'inverse of five',0,U64)
    bound=_exact(bound,'divisibility bound',0,U64)
    product=(x*inverse)&U64
    rotated=(product>>1)|((product&1)<<63)
    return rotated<=bound


def _exact_domain(n,label='normal-form'):
    # The raw RSI value is an exact unsigned low-63-bit integer:
    # bool/float spellings hash-compare inside the domain (True
    # returned (True, 8), 10.0 returned (1.0, 7)) and an int
    # subclass can lie through __mod__/__floordiv__ about the
    # trailing-zero count, so refuse anything but an exact int.
    if type(n) is not int or not 0<=n<(1<<63):
        raise ValueError(f'{label} domain is the unsigned low63 bits')
    return n


def normal_form(n):
    """Independent mathematical normal form; not a recovered target implementation."""
    n=_exact_domain(n)
    if n==0:
        return 0,0
    coefficient,scale=n,8
    while scale and coefficient%10==0:
        coefficient//=10;scale-=1
    return coefficient,scale


def limb_relation(n,params):
    """Algebraic split-limb recurrence used only to check the preparation theorem."""
    n=_exact_domain(n,'limb-relation')
    params=_validated_params(params)
    if n==0:
        return 0,0
    high0=n>>32;low=n&U32
    highs=[high0]+[((high0>>r['preshift'])*r['multiplier'])>>r['shift'] for r in params['high']]
    for k in range(8):
        mixed=(highs[k]%10)*(1<<32)+low
        if not divisible_ten(mixed,params['inverse_five'],params['divisibility_bound']):
            return (highs[k]<<32)|low,8-k
        low=(mixed*params['low_multiplier'])>>64
    return (highs[8]<<32)|low,0


def analyze(data):
    _,fs,_=fde_extents(data);f=next((f for f in fs if (f['start'],f['end'])==(START,END)),None)
    if f is None:
        raise ValueError('WireQty preparation FDE changed')
    secs=sections(data);p=_validated_params(_parameters(secs,data),certificates=True);proofs=[]
    for row in p['high']:
        d=row['divisor']>>row['preshift'];n=HMAX>>row['preshift']
        if row['multiplier']*n>U64:
            raise ValueError('high-limb product no longer fits u64')
        proofs.append(reciprocal(row['multiplier'],row['shift'],d,n))
    proofs.append(reciprocal(p['low_multiplier'],64,10,10*(1<<32)-1))
    if (p['inverse_five']*5)&U64!=1 or p['divisibility_bound']!=U64//10:
        raise ValueError('modular divisibility certificate changed')
    for site,shift_site in REM:
        _require(_read(secs,data,site,3)[1] in (b'\x48\x69\xc0',b'\x49\x69\xc0'),
                 'remainder multiplier instruction changed')
        c=struct.unpack('<I',_read(secs,data,site+3,4)[1])[0]
        shr=_read(secs,data,shift_site,4)[1]
        _require(shr[:3]==b'\x48\xc1\xe8','remainder shift instruction changed')
        proofs.append(reciprocal(c,shr[3],10,HMAX//10))
    for site,shift_site,mask_site,n,mask in SMALL:
        _require(_read(secs,data,site,3)[1]==b'\x41\x69\xc0',
                 'small-limb multiplier instruction changed')
        c=struct.unpack('<I',_read(secs,data,site+3,4)[1])[0]
        shr=_read(secs,data,shift_site,3)[1]
        _require(shr[:2]==b'\xc1\xe8','small-limb shift instruction changed')
        shift=shr[2]
        proofs.append(reciprocal(c,shift,5,n))
        if _read(secs,data,mask_site,3)[1]!=b'\x83\xe0'+bytes([mask]) or n*c>U32:
            raise ValueError('small-limb mask/product certificate changed')
        # Exhaustive bounded high-word subdomains, at most 21475 values.
        for h in range(n+1):
            q=(h*c)>>shr[2]
            twice=q&(~1 if mask==0xfe else 0x3e)
            if twice*5!=10*(h//10) or not 0<=h-twice*5<10:
                raise ValueError('small-limb remainder certificate failed')
    for k,site in enumerate(FLAGS):
        code=_read(secs,data,site,5)[1]
        if code[0]!=0xbf or struct.unpack_from('<I',code,1)[0]!=(8-k)<<16:
            raise ValueError('scale-selection immediate changed')
    for site in TEST_BRANCHES:
        branch=_read(secs,data,site,2)[1]
        if branch[0]!=0x76 or not 0<branch[1]<0x80:
            raise ValueError('divisibility JBE polarity changed')
    rels=_rela_records(secs,data)
    if any(rels.get(a)!=(8,v) for a,v in BINDINGS.items()):
        raise ValueError('WireQty code/source relocation changed')
    path=b'l1/src/wire_qty.rs'
    if _read(secs,data,0x43e2bd,len(path))[1]!=path or _read(secs,data,0x6482058,16)[1]!=struct.pack('<QII',len(path),29,48):
        raise ValueError('WireQty source Location changed')
    for a,text in [(0x7c66fd,b'called `Result::unwrap()` on an `Err` value'),(0x7c66c0,b'a Display implementation returned an error unexpectedly')]:
        if _read(secs,data,a,len(text))[1]!=text:
            raise ValueError('WireQty diagnostic changed')
    proofs=list({json.dumps(row,sort_keys=True):row for row in proofs}.values())
    off,body=_read(secs,data,START,END-START)
    if hashlib.sha256(body).hexdigest()!=BODY_SHA:
        raise ValueError('WireQty preparation instruction dataflow changed')
    rawframes={}
    for kind in ['fde','cie']:
        va=f[kind];n=struct.unpack('<I',_read(secs,data,va,4)[1])[0]+4
        _require(n>=8 and n%4==0,'unwind frame length is not a whole record')
        rawframes[kind]={'va':hex(va),'bytes_hex':_read(secs,data,va,n)[1].hex()}
    return {'target_sha256':SHA,'start':hex(START),'end':hex(END),'bytes':END-START,'instructions':237,
            'file_offset':hex(off),'body_sha256':BODY_SHA,'frames':rawframes,
            'parameters':p,'reciprocal_certificates':proofs,
            'modular_divisibility_proof':'Odd x rotates a set bit into bit63, exceeding bound. Even x=2z gives y=(z*inv5) mod2^63; y<=floor((2^63-1)/5) iff z=5y, since 5y cannot wrap. Therefore predicate iff x is divisible by10.',
            'preparation_theorem':'For raw RSI N in[0,2^63-1], coefficient/scale abstract tuple removes at most8 trailing decimal zeros, with N=coefficient*10^(8-scale); zero maps to(0,0).',
            'prepared_words':'RSP+0x20=(scale<<16); +0x24=0; +0x28=coefficient low32; +0x2c=coefficient high32',
            'relative_bindings':{hex(a):hex(v) for a,v in BINDINGS.items()},
            'captured_code_executed':False,
            'limits':'Static scalar preparation before opaque formatter only. Original Rust input/niche representation, Decimal ABI, wire quantity units, rendered string, caller reachability, formatter/error/unwind closure and reconstruction gates are unproved. Sign-bit-set path reaches an unwrap diagnostic, not a proven negative-quantity policy.'}


def generate(binary,output):
    output = _exact_packet_path(output, 'output')
    _require(isinstance(binary,Path) and isinstance(output,Path),
             'binary and output must be paths')
    _require(not output.exists() or output.is_dir(),
             'output exists and is not a directory')
    data=binary.read_bytes()
    if len(data)!=105896032 or hashlib.sha256(data).hexdigest()!=SHA:
        raise ValueError('expected pinned node115')
    report=analyze(data);output.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory() as directory:
        snapshot=Path(directory)/'node115.elf';snapshot.write_bytes(data)
        frames=subprocess.check_output(['readelf','-wf',str(snapshot)],text=True)
        rows=[l for l in frames.splitlines() if f'pc={START:016x}..{END:016x}' in l]
        frame_len=len(bytes.fromhex(report['frames']['fde']['bytes_hex']))-4
        if len(rows)!=1 or re.fullmatch(
                rf'[0-9a-f]{{8}} {frame_len:016x} [0-9a-f]{{8}} FDE '
                rf'cie=[0-9a-f]{{8}} pc={START:016x}\.\.{END:016x}',rows[0]) is None:
            raise ValueError('native WireQty FDE disagreement')
        asm=subprocess.check_output(['objdump','-d','-M','intel','--insn-width=16',f'--start-address={START:#x}',f'--stop-address={END:#x}',str(snapshot)],text=True)
        if f'{snapshot}:     file format elf64-x86-64' not in asm.splitlines():
            raise ValueError('native disassembly does not name the snapshot')
        ins=decode_export(asm,START,END,read(data,START,END-START)[1])
        required={a for a,_,s,_,_ in HIGH}|{s for a,_,s,_,_ in HIGH}|set(FLAGS)|set(TEST_BRANCHES)|{0x41c584f,0x41c585f,0x41c5870,0x41c5a92,0x41c5a96,0x41c5a9e,0x41c5aa2,0x41c5aeb,0x41c5b4a}
        if len(ins)!=237 or not required<=set(ins):
            raise ValueError('native WireQty instruction count/boundary disagreement')
        (output/'body.objdump.txt').write_bytes(asm.replace(str(snapshot),'<authenticated-node115>').encode('utf-8'))
        (output/'frames.txt').write_bytes(('\n'.join(rows)+'\n').encode('utf-8'))
    (output/'records.json').write_bytes((json.dumps(report,indent=2)+'\n').encode('utf-8'))
    return report


if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--binary',type=Path,default=TARGET)
    ap.add_argument('--output',type=Path,default=ROOT/'work/wire-qty-normal-form115')
    args=ap.parse_args();r=generate(args.binary,args.output)
    print(json.dumps({'bytes':r['bytes'],'instructions':237,'captured_code_executed':False}))
