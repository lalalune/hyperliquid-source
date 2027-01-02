"""RE-010 #3925 | Vault Debug vtable and notional formatter placement."""
import argparse
import io
import json
from pathlib import Path
import runpy
import re
import struct

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
PACKET = 'research/work-items/RE-010-i3925-vaults-debug-tables'
lib = runpy.run_path('research/work-items/RE-010-i3925-vaults-typed-tracker/check.py')
v,reg,frame,extents,relatives = (lib[k] for k in ('v','reg','frame','extents','relatives'))
STATE, OWN, BASIS = 0x44dbab0,0x44e5c60,0x46dcd10
TARGETS = {165:STATE,221:OWN,199:BASIS,196:0x46a69d0,293:0x44e5af0,296:0x3d52360,392:0x44dbcf0,527:0x1628bc0,566:0x162a760,124:0x1688450}
SHAPES = [(8,8),(8,8),(16,8),(8,8),(12,4),(8,8)]
METHODS = [124,199,221,196,293,296]


def tables(blob,rel,base):
    out = []
    for i,shape in enumerate(SHAPES):
        p = base+32*i
        assert struct.unpack('<QQQQ',v.va_bytes(blob,p,32))==(0,*shape,0)
        assert not any(x in rel for x in (p,p+8,p+16))
        out.append(rel[p+24])
    return out


def extract(directory):
    exe = (directory/'fields').read_bytes()
    elf = ELFFile(io.BytesIO(exe))
    rel = relatives(elf)
    fs = extents(exe)
    symbols = elf.get_section_by_name('.symtab')
    found = {}
    for path in [*sorted(directory.glob('fields.fields*.rcgu.o')),*sorted(directory.glob('fields.chrono*.rcgu.o')),*sorted(directory.glob('fields.core*.rcgu.o'))]:
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        tab = obj.get_section_by_name('.symtab')
        for sym in tab.iter_symbols():
            n = sym['st_size']
            if sym['st_info']['type']!='STT_FUNC' or n not in (165,221,199,196,293,296,392,527,566,124):
                continue
            if n==124 and '5floatdNtB7_5Debug3fmt' not in sym.name:
                continue
            if n==196 and 'Ntli' not in sym.name:
                continue
            sec = obj.get_section(sym['st_shndx'])
            assert n==sec['sh_size'] and sym['st_value']==0 and n not in found
            b,rs = sec.data(),[]
            for r in obj.get_section_by_name('.rela'+sec.name).iter_relocations():
                y = tab.get_symbol(r['r_info_sym'])
                name = y.name or obj.get_section(y['st_shndx']).name
                i = r['r_offset']
                assert r['r_addend']==(-5 if (n,i)==(124,48) else -4) and r['r_info_type'] in (2,4,9) and b[i:i+4]==bytes(4)
                rs.append(dict(offset=i,kind=r['r_info_type'],width=4,symbol=name,addend=r['r_addend'],rodata_bytes=None))
            linked, = symbols.get_symbol_by_name(sym.name)
            a = linked['st_value']
            assert linked['st_size']==n==fs[a]['end']-a and fs[a]['lsda'] is None
            t = v.va_bytes(exe,a,n)
            assert v.bp.compare(b,t,rs)['relocation_qualified']
            refs = [a+r['offset']-r['addend']+struct.unpack_from('<i',t,r['offset'])[0] for r in rs]
            found[n] = (a,b,rs,refs,frame(exe,fs[a],'cie'),frame(exe,fs[a],'fde'))
    base = found[221][3][2]
    methods = tables(exe,rel,base)
    assert methods[1:]==[found[n][0] for n in METHODS[1:]]
    assert found[124][0]==methods[0]
    assert any(s['st_value']==methods[0] and '5floatd' in s.name for s in symbols.iter_symbols())
    assert [found[n][3][i] for n,i in [(221,2),(221,5),(165,8),(165,4),(165,2),(165,0)]]==[
        base+32*i for i in range(6)]
    for n in (293,296):
        assert found[n][3][2]==found[n][3][5]==found[392][0]
    for i,n in [(2,527),(3,566)]:
        assert rel[found[392][3][i]]==found[n][0]
    return exe,found,methods


def predict(data,fs,exe,found):
    for n,a in TARGETS.items():
        assert v.va_bytes(data,a,n)==bytes(n)
    elf = ELFFile(io.BytesIO(data))
    rel = relatives(elf)
    ro = elf.get_section_by_name('.rodata')
    raw = ro.data()
    def unique(b):
        assert raw.count(b)==1
        return ro['sh_addr']+raw.index(b)

    def got(d):
        p, = [p for p,x in rel.items() if x==d]
        return p

    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    md.detail = True
    def ref(a,n,i):
        assert fs[a]['end']==a+n
        ins, = [x for x in md.disasm(v.va_bytes(data,a,n),a)
                if 'rip' in x.op_str and x.address+x.disp_offset==a+i and x.disp_size==4]
        return ins.address+ins.size+ins.disp

    anchor, = [p for p,x in rel.items() if x==OWN]
    base = anchor-24-64
    methods = tables(data,rel,base)
    assert [fs[x]['end']-x for x in methods]==METHODS
    assert methods[0]==0x1688450 and methods[1]==BASIS
    assert ref(0x41ca200,120,26)==BASIS
    pool = unique(b'OwnershipUserStatebasis')
    frac, = [ro['sh_addr']+i for i in range(0,len(raw)-8,8)
             if raw[i:i+8]==b'fraction' and raw[i-1] not in (32,95) and not chr(raw[i+8]).isalpha()]
    assert raw.count(b'fraction')==37
    finish = {' }':ref(0x167f7c0,170,120),'}':ref(0x167f7c0,170,141)}
    assert [v.va_bytes(data,a,len(k)) for k,a in finish.items()]==[b' }',b'}']
    ds = {165:[base+160,unique(b'last_deposit_time'),base+128,unique(b'vault_entry_time'),
               base+96,pool+9,unique(b'ownership'),unique(b'net_ledger_change'),base+64,got(0x167f870)],
          221:[pool,frac,base,got(0x167d950),pool+18,base+32,finish[' }'],finish['}']]}
    peer = [ref(0x46dcc40,199,i) for i in (16,54,74,93,110,124,141,158,169)]
    assert v.va_bytes(data,peer[0],4)==b'Ntli' and v.va_bytes(data,rel[peer[5]],4)==b'Perp'
    assert peer[4]==peer[7]==got(0x1680500)
    unsigned = ref(0x44e61c0,51,12)
    assert rel[unsigned]==0x1689420 and ref(0x44dbf30,54,15)==unsigned
    ds[199] = [unique(b'Ntl)'),peer[1],unsigned,*peer[3:]]
    assert ds[199][-1]==ds[199][0]+3
    assert methods[1:]==[TARGETS[n] for n in METHODS[1:]]
    ds[196] = peer
    def inner(a):
        return [ref(a,392,i) for i in (34,83,110,151,180,251,270,322,347,370)]
    dt = inner(0x26a11e0)
    assert dt==inner(0x4e39390)
    assert dt[2:4]==dt[6:8]==[got(0x1628bc0),got(0x162a760)]
    assert v.va_bytes(data,dt[0],4)==b'Time'
    ds[392] = dt
    ds[293] = ds[296] = [dt[0],dt[1],TARGETS[392],dt[4],dt[5],TARGETS[392],dt[8],dt[9]]
    # Distinguish identical internals.rs Locations by their date-module neighbours.
    def location(p,suffix,line,col):
        if p not in rel:
            return False
        size,x,y = struct.unpack('<QII',v.va_bytes(data,p+8,16))
        return (x,y)==(line,col) and size<1024 and v.va_bytes(data,rel[p],size).endswith(suffix)
    internals = [p for p in rel if 0x430400<=rel[p]<0xb9ea40 and location(p,b'/naive/internals.rs',264,27)]
    assert len(internals)==8
    loc, = [p for p in internals if location(p-24,b'/naive/date/mod.rs',325,50)
            and location(p-48,b'/naive/date/mod.rs',335,54)]
    source_rel = relatives(ELFFile(io.BytesIO(exe)))
    src = found[527][3][4]
    n,x,y = struct.unpack('<QII',v.va_bytes(exe,src+8,16))
    assert v.va_bytes(exe,source_rel[src],n).endswith(b'/naive/internals.rs') and (x,y)==(264,27)
    anchor = rel[loc+80]
    assert v.va_bytes(data,anchor,48)==b'-SystemTimeErrorUTCsystem time before Unix epoch'
    lookup = v.va_bytes(exe,found[527][3][0],733)
    times = b''.join(v.va_bytes(exe,found[566][3][i],10) for i in (3,5,1))
    def nearest(pattern,count):
        matches = [ro['sh_addr']+x.start() for x in re.finditer(re.escape(pattern),raw)]
        assert len(matches)==count
        return min(matches,key=lambda a:abs(a-anchor))
    table = nearest(lookup,8)
    formats = nearest(times,7)
    ds[527] = [table,got(0x1688c00),unique(v.va_bytes(exe,found[527][3][2],8)),got(0x1680500),loc,got(0x1680cbf)]
    ds[566] = [got(0x1688a20),formats+20,got(0x1688a20),formats,got(0x1688a20),formats+10,got(0x1680500)]
    # Bind the core formatter through its existing libcore comparison.
    libcore = Path('research/work-items/RE-002-node115-std-formatters-link/linked-comparison.json')
    prior = json.loads(libcore.read_bytes())
    assert prior['target_sha256']==v.TARGET_SHA256
    entry, = [x for x in prior['records'] if x['start']==methods[0]]
    assert entry['unlinked_sha256']==v.sha(found[124][1])
    fields = entry['builds'][0]['fields']
    for r,(pos,k,symbol,d,addend) in zip(found[124][2],fields,strict=True):
        assert (pos,k,addend)==(r['offset'],r['kind'],r['addend'])
        if k==4:
            assert r['symbol']==symbol
    ds[124] = [x[3] for x in fields]
    return base,methods,ds,peer


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--write',action='store_true')
    args = ap.parse_args()
    data = v.load_target()
    fs = extents(data)
    print(v.TARGET_SHA256)
    exe,found,methods = extract(Path('work/v28/f1'))
    assert (exe,found,methods)==extract(Path('work/v28/f2'))
    text = v.TextView(data)
    off = data.index(text.blob)-text.va
    blind = bytearray(data)
    for n,a in TARGETS.items():
        blind[off+a:off+a+n] = bytes(n)
    base,dests,ds,peer = predict(bytes(blind),fs,exe,found)
    print('six tables at',hex(base),'methods',*[hex(x) for x in dests])
    print('f64 method bound to core with Display and exponent formats retained')
    other = 0x646a1c0
    rel = relatives(ELFFile(io.BytesIO(data)))
    assert rel[other+24]==dests[0] and v.va_bytes(data,other,32)==v.va_bytes(data,base,32)
    rows,placed,obj = [],b'',b''
    for n in (165,221,199,196,293,296,392,527,566,124):
        a,b,rs,refs,cie,fde = found[n]
        start = TARGETS[n]
        row = fs[start]
        assert row['section']=='.text' and row['end']==start+n and row['lsda'] is None
        t = v.va_bytes(data,start,n)
        hits = v.masked_hits(data,b,rs)
        assert start in hits
        before,actual,_,neg = v.check(data,start,b,rs)
        actual = [x-4-r['addend'] for r,x in zip(rs,actual,strict=True)]
        assert ds[n]==actual
        count = n-4*len(rs)
        assert neg==dict(bit_flip_sites=count,bit_flips_rejected=count,
                         reloc_shifts_rejected=len(rs),truncation_rejected=1)
        assert not v.bp.compare(b,v.va_bytes(data,start+1,n),rs)['relocation_qualified']
        assert cie==frame(data,row,'cie')
        moved = bytearray(fde)
        struct.pack_into('<Ii',moved,4,row['fde']+4-row['cie'],start-row['fde']-8)
        original = frame(data,row,'fde')
        if n in (527,566):
            assert len(moved)==80 and len(original)==76
            assert moved[:4]==struct.pack('<I',76) and original[:4]==struct.pack('<I',72)
            assert moved[4:]==original[4:]+bytes(4)
            print('FDE difference',hex(start),'length 80 vs 76, four trailing DW_CFA_nop bytes')
        else:
            assert moved==original
        rec = dict(start=start,end=start+n,object_offset=len(obj),slots=rs,masked_hits=hits,
                   object_sha256=v.sha(b),target_sha256=v.sha(t),before=before,controls=neg,
                   cie=cie.hex(),placed_fde=moved.hex(),target_frame=row,target_fde=original.hex(),observed=actual)
        obj += b
        if n in (165,221,199,196,527,566,124):
            assert hits==[start]
        if n==392:
            assert min(hits,key=lambda x:abs(x-OWN))==start and len(hits)==3
        code = bytearray(b)
        for r,d in zip(rs,ds[n],strict=True):
            i = r['offset']
            struct.pack_into('<i',code,i,d-start-i+r['addend'])
        assert bytes(code)==t and v.masked_hits(data,bytes(code),[])==[start]
        for r in rs:
            bad = code.copy()
            bad[r['offset']] ^= 1
            assert bad!=t and v.bp.compare(bytes(bad),t,rs)['relocation_qualified']
        if n==221:
            bad = code.copy()
            struct.pack_into('<i',bad,70,other-start-74)
            assert v.bp.compare(bytes(bad),t,rs)['relocation_qualified']
            assert bad!=t and not v.masked_hits(data,bytes(bad),[])
        literals = {165:{1:17,3:16,5:9,6:9,7:17},221:{0:9,1:8,4:5,6:2,7:1},199:{0:3,3:5,6:5,8:1},124:{0:16,1:8,2:8}}
        for k,length in literals.get(n,{}).items():
            assert v.va_bytes(exe,refs[k],length)==v.va_bytes(data,ds[n][k],length)
        rec.update(placed_offset=len(placed),predicted=ds[n])
        placed += bytes(code)
        print(hex(start),before['raw_equal_bytes'],count,len(rs),n,len(cie),len(moved),
              'placed',v.sha(b))
        rows.append(rec)
    assert len(placed)==len(obj)==2979
    print('two builds, ten ranges erased, 81 placed fields, f64 twin rejected')
    doc = dict(target_sha256=v.TARGET_SHA256,base=base,methods=dests,shapes=SHAPES,
               peer=peer,records=rows)
    files = {'object.bin':obj,'placed.bin':placed,'records.json':(json.dumps(doc,indent=1)+'\n').encode()}
    for path,b in files.items():
        if args.write:
            (HERE/path).write_bytes(b)
        saved = (HERE/path).read_bytes()
        if path=='records.json':
            assert lib['stable'](saved)==lib['stable'](b)
        else:
            assert saved==b


if __name__=='__main__':
    main()
