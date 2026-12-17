"""Authenticated node115 raw-day constructor, inert original ELF only."""
from pathlib import Path
import hashlib,json,struct
from elf_index import sections
from evm_amount_scale import Image
from fde_extents import eh_frame_records
ROOT=Path(__file__).resolve().parents[1]
TARGET=ROOT/'artifacts/node/115/hl-node'
SHA256='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END=0x1628f50,0x16290ca
BODY_SHA256='3e1c87803439d929d85b9ff77ea4ba6fca238fe6584dfdcea4ea56e4a353581d'
TABLE1_VA,TABLE2_VA=0x46bcaa,0x46be3b
Reader=Image

def require(ok,message):
    if not ok:raise ValueError(message)


def _exact_section(data, secs, name, typ, flags_mask):
    """The one named section of the expected type/flags, in file.

    A duplicated, wrong-type, non-alloc or truncated section must
    refuse instead of letting first-match order or a short slice
    decide which bytes the census reads.
    """
    # Validate every row with .get() first: a row missing a
    # field must refuse as ValueError, not escape as KeyError.
    for row in secs:
        if type(row.get('name')) is not str:
            raise ValueError('section name is not a string')
        for field in ('type', 'flags', 'address', 'offset', 'size'):
            if type(row.get(field)) is not int:
                raise ValueError(f"section {field} is not an exact int")
    rows = [sec for sec in secs if sec['name'] == name]
    if len(rows) != 1:
        raise ValueError(f'expected exactly one {name}, found {len(rows)}')
    sec = rows[0]
    if sec['type'] != typ or sec['flags'] & flags_mask != flags_mask:
        raise ValueError(f'{name} has unexpected type/flags')
    if sec['address'] < 0 or sec['size'] < 0 or sec['offset'] < 0 \
            or sec['offset'] + sec['size'] > len(data):
        raise ValueError(f'{name} runs outside the file')
    return sec


def _exact_relocations(data, secs=None):
    secs = sections(data) if secs is None else secs
    # Validate every row before any comparison decides which
    # rows the census reads: a malformed row (e.g. type "4")
    # must refuse as ValueError, not be silently skipped while
    # a duplicate binding hides in it.
    for sec in secs:
        if type(sec.get('name')) is not str:
            raise ValueError('section name is not a string')
        for field in ('type', 'flags', 'address', 'offset', 'size'):
            if type(sec.get(field)) is not int:
                raise ValueError(f"section {field} is not an exact int")
    # An alloc SHT_REL section carries runtime slot bindings
    # this RELA census would silently miss, so a duplicated
    # slot could hide there. Non-alloc debug relocation
    # sections (.rel.debug_*) bind no runtime slots: ignore.
    if any(sec['type'] == 9 and sec['flags'] & 0x2 for sec in secs):
        raise ValueError('unexpected SHT_REL section')
    sec = _exact_section(data, secs, '.rela.dyn', 4, 0x2)
    if sec['size'] % 24:
        raise ValueError(
            '.rela.dyn size is not a whole number of entries')
    out = {}
    for address, info, addend in struct.iter_unpack(
            '<QQq', data[sec['offset']:sec['offset'] + sec['size']]):
        if address in out:
            raise ValueError(f'duplicate relocation slot {address:#x}')
        out[address] = (info, addend)
    # Any other SHT_RELA section (e.g. .rela.plt) can carry a
    # second binding for a slot this census checks, so fold its
    # slots into the duplicate check instead of ignoring it.
    # The returned census stays the .rela.dyn bindings only.
    seen = set(out)
    for other in secs:
        # Only alloc SHT_RELA sections can carry a second
        # runtime binding; non-alloc .rela.debug_* sections
        # relocate debug data and are ignored.
        if other is sec or other['type'] != 4 or not other['flags'] & 0x2:
            continue
        _exact_section(data, [other], other['name'], 4, 0x2)
        if other['size'] % 24:
            raise ValueError(
                f"{other['name']} size is not a whole number of entries")
        for address, info, addend in struct.iter_unpack(
                '<QQq',
                data[other['offset']:other['offset'] + other['size']]):
            if address in seen:
                raise ValueError(
                    f'duplicate relocation slot {address:#x}')
            seen.add(address)
    return out


def _alloc_rela_entries(data, secs=None):
    """Every alloc SHT_RELA entry, .rela.dyn and others alike.

    A matching binding at a different slot in e.g. .rela.plt
    must count toward a uniqueness census, not stay invisible
    because only the .rela.dyn dict was returned.
    """
    secs = sections(data) if secs is None else secs
    _exact_relocations(data, secs)  # validation + duplicate slots
    entries = []
    for sec in secs:
        if sec['type'] == 4 and sec['flags'] & 0x2:
            entries.extend(struct.iter_unpack(
                '<QQq', data[sec['offset']:sec['offset'] + sec['size']]))
    return entries


def _mapped_section(data, secs, va, n):
    """The one alloc file-backed section mapping [va, va+n)."""
    if type(va) is not int or type(n) is not int or va < 0 or n < 0:
        raise ValueError('mapping span is not an exact non-negative span')
    # Validate every row before any comparison, and decide
    # uniqueness among alloc file-backed sections only: a
    # non-alloc overlap must not block the alloc mapping, and a
    # malformed row must refuse as ValueError, not TypeError.
    for s in secs:
        if type(s.get('name')) is not str:
            raise ValueError('section name is not a string')
        for field in ('type', 'flags', 'address', 'offset', 'size'):
            if type(s.get(field)) is not int:
                raise ValueError(f"section {field} is not an exact int")
    matches = [s for s in secs if s['type'] != 8 and s['flags'] & 0x2
               and s['address'] <= va
               and va + n <= s['address'] + s['size']]
    if len(matches) != 1:
        raise ValueError('expected one file-backed mapping')
    sec = matches[0]
    if sec['address'] < 0 or sec['size'] < 0 or sec['offset'] < 0 \
            or sec['offset'] + sec['size'] > len(data):
        raise ValueError('mapping section runs outside the file')
    return sec


def _read_exact(data, secs, va, size):
    # Uniqueness among alloc file-backed sections only, exact
    # span, full-length result. Image.read() instead took the
    # first section in dict order (flags discarded, duplicate
    # names last-wins, non-alloc sections included), so a
    # shadow section could decide which bytes were certified.
    s = _mapped_section(data, secs, va, size)
    off = s['offset'] + va - s['address']
    raw = bytes(data[off:off + size])
    if len(raw) != size:
        raise ValueError('mapping runs outside the file')
    return raw



def days_from_civil(year,month,day):
    """Mathematical proleptic Gregorian days since1970; astronomical years.

    Python // is floor division: no additional negative-year truncation repair.
    This is an independently written calendar cross-check, not captured code.
    """
    require(type(year) is int and type(month) is int and type(day) is int,'Integer date required')
    require(1<=month<=12 and 1<=day<=31,'Bounded calendar fields required')
    leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
    month_days = (31, 29 if leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)
    require(day <= month_days[month - 1], 'Bounded calendar fields required')
    year-=int(month<=2);era=year//400;y=year-era*400
    doy=(153*(month+(-3 if month>2 else 9))+2)//5+day-1
    return era*146097+y*365+y//4-y//100+doy-719468

def analyze(data,strict=True):
    if strict:require(len(data)==105896032 and hashlib.sha256(data).hexdigest()==SHA256,'Wrong captured target')
    secs=sections(data)
    # Exactly one alloc+exec .text (mask 0x6), fully in file,
    # containing the constructor body.
    text=_exact_section(data,secs,'.text',1,0x6)
    require(text['address']<=START and END<=text['address']+text['size'],'Constructor outside .text')
    _,frames=eh_frame_records(data);found=[f for f in frames if f['start']==START]
    require(len(found)==1 and found[0]['end']==END,'Native constructor FDE changed')
    require(not any(f['start']<END and f['end']>START and f!=found[0] for f in frames),'Overlapping native FDE')
    body=_read_exact(data,secs,START,END-START)
    if strict:require(hashlib.sha256(body).hexdigest()==BODY_SHA256,'Native constructor body changed')
    from capstone import Cs,CS_ARCH_X86,CS_MODE_64,CS_OP_MEM
    cs=Cs(CS_ARCH_X86,CS_MODE_64);cs.detail=True;instructions=list(cs.disasm(body,START))
    require(sum(i.size for i in instructions)==len(body),'Incomplete native export')
    rips=[]
    for i in instructions:
        for op in i.operands:
            if op.type==CS_OP_MEM and i.reg_name(op.mem.base)=='rip':rips.append(dict(site=hex(i.address),target=hex(i.address+i.size+op.mem.disp),mnemonic=i.mnemonic,bytes=i.bytes.hex()))
    expected=[(0x1628fb5,TABLE1_VA),(0x162905b,TABLE2_VA),(0x1629089,0x64053c0),(0x1629090,0x64df848),(0x1629096,0x6405420),(0x16290a2,0x64df620),(0x16290a8,0x64053d8),(0x16290b7,0x64df620),(0x16290bd,0x64053f0),(0x16290c4,0x64df520)]
    require([(int(r['site'],16),int(r['target'],16)) for r in rips]==expected,'Native RIP/call mapping changed')
    tables=[]
    for va,size,digest in [(TABLE1_VA,401,'25aaa39a8eb1ce46f7d87855944e78f393cc34f6077d322918ad212015ad9f46'),(TABLE2_VA,400,'d4998d79b18634a4227880dc249c5744dc4e028a3829363494a6a3a2e1cc82f4')]:
        b=_read_exact(data,secs,va,size)
        if strict:require(hashlib.sha256(b).hexdigest()==digest,'Native date table changed')
        tables.append(dict(va=hex(va),bytes=size,sha256=hashlib.sha256(b).hexdigest(),bytes_hex=b.hex()))
    if strict:
        def leap(y):return y%4==0 and (y%100!=0 or y%400==0)
        generated_leaps=bytes(sum(leap(y) for y in range(i)) for i in range(401))
        generated_flags=bytes((0 if leap(y) else 8)|((days_from_civil(y,1,1)-days_from_civil(0,1,1)+3)%7+1) for y in range(400))
        require(_read_exact(data,secs,TABLE1_VA,401)==generated_leaps,'Gregorian leap-table cross-check failed')
        require(_read_exact(data,secs,TABLE2_VA,400)==generated_flags,'Gregorian flag-table cross-check failed')
    # Exact .rela.dyn census: Image.section() returned the
    # last same-named section regardless of type/flags, and a
    # duplicate slot in another alloc SHT_RELA section (or an
    # alloc SHT_REL section) was invisible. Refuse instead.
    rels=_exact_relocations(data,secs)
    def relative(slot):
        require(slot in rels,'Unique RELATIVE relocation required')
        info,addend=rels[slot]
        require(info==8 and addend>=0,'Unique RELATIVE relocation required')
        return (slot,info,addend)
    locations=[]
    for va,path,line,column in [(0x64053c0,'date/mod.rs',2325,9),(0x6405420,'internals.rs',80,9),(0x64053d8,'date/mod.rs',2326,27),(0x64053f0,'date/mod.rs',2326,9)]:
        raw=_read_exact(data,secs,va,24);zero,length,l,c=struct.unpack('<QQII',raw);rr=relative(va);name=_read_exact(data,secs,rr[2],length).decode('utf8')
        require(zero==0 and name=='/home/ubuntu/hl/code_Mainnet/z_vendor/chrono/src/naive/'+path and (l,c)==(line,column),'Vendored native Location changed')
        locations.append(dict(va=hex(va),raw=raw.hex(),path=name,line=l,column=c,relocation=list(rr)))
    panics=[]
    for slot,address in [(0x64df848,0x1681e40),(0x64df620,0x1680cbf),(0x64df520,0x1681da0)]:
        rr=relative(slot);require(rr[2]==address,'Panic relocation target changed');fs=[f for f in frames if f['start']==address];require(len(fs)==1,'Panic FDE not unique')
        panics.append(dict(slot=hex(slot),address=hex(address),fde=fs[0],body_sha256=hashlib.sha256(_read_exact(data,secs,address,fs[0]['end']-address)).hexdigest(),relocation=list(rr)))
    f=found[0];raw_frames={}
    for kind in ('fde','cie'):
        va=f[kind];length=int.from_bytes(_read_exact(data,secs,va,4),'little')+4;raw_frames[kind]=dict(va=hex(va),bytes_hex=_read_exact(data,secs,va,length).hex())
    return dict(target_sha256=SHA256,owner=dict(start=hex(START),end=hex(END),bytes=len(body),instructions=len(instructions),sha256=hashlib.sha256(body).hexdigest(),frames=raw_frames),rips=rips,tables=tables,locations=locations,panic_boundaries=panics,original_instruction_export=[f'{i.address:x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in instructions],limits='Raw i32-to-packed-u32 constructor only. Vendored path is observed, source version not established. Panic helpers, callers, typed ABI and full node remain unclosed. No captured execution.')
