#!/usr/bin/env python3
"""MIT. Offline full formatter rebuild and bridge caller/vtable evidence replay."""
import hashlib, io, json, struct, subprocess, sys, tempfile
from pathlib import Path
from elftools.elf.elffile import ELFFile
P = Path(__file__).resolve().parent
ROOT = P.parents[2]
def check(ok, msg):
    if not ok: raise ValueError(msg)
def sha(raw): return hashlib.sha256(raw).hexdigest()
class Image:
    def __init__(self, raw):
        self.raw=raw; self.elf=ELFFile(io.BytesIO(raw))
        check(self.elf['e_machine']=='EM_X86_64' and self.elf.little_endian, 'ELF machine')
        self.sections=list(self.elf.iter_sections())
        rel=self.elf.get_section_by_name('.rela.dyn')
        self.rel={r['r_offset']:r['r_addend'] for r in rel.iter_relocations() if r['r_info_type']==8} if rel else {}
    def read(self,a,n):
        check(n>=0, 'negative length')
        for s in self.sections:
            if s['sh_type']!='SHT_NOBITS' and s['sh_addr'] and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size']:
                off=s['sh_offset']+a-s['sh_addr'];return self.raw[off:off+n]
        raise ValueError('read outside file-backed section')
    def relative(self,a): return a+4+struct.unpack('<i',self.read(a,4))[0]
    def ptr(self,a):
        check(a in self.rel,'missing RELATIVE pointer');return self.rel[a]
def compare(source,target,slit,tlit):
    check(len(source)==len(target)==25,'complete 25-byte extent')
    check(source[:14]==target[:14] and source[18:]==target[18:],'unmasked instruction mismatch')
    check(source[11:14]==b'\x48\x8d\x35','literal operand opcode')
    check(slit==tlit==b'a string','literal identity')
def vtable(image,a,fdes):
    check(struct.unpack('<QQQ',image.read(a,24))==(0,0,1),'ZST vtable header')
    check(a not in image.rel,'nontrivial drop')
    method=image.ptr(a+24)
    check(fdes.get(method)==method+25,'complete method FDE')
    return method

def main():
    prior=json.loads((P/'prior-inputs.json').read_text(encoding="utf-8"))
    for path,digest in prior['files'].items(): check(sha((ROOT/path).read_bytes())==digest,'prior pin drift '+path)
    pins=json.loads((P/'pins.json').read_text(encoding="utf-8"))
    for path,digest in pins.items(): check(sha((ROOT/path).read_bytes())==digest,'input drift '+path)
    raw=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    check(sha(raw)==prior['target_sha256'],'target digest')
    t=Image(raw)
    sys.path.insert(0,str(ROOT/'tools'))
    from fde_extents import eh_frame_records
    fdes={r['start']:r['end'] for r in eh_frame_records(raw)[1]}
    previous=json.loads((P/'prior-results.json').read_text(encoding="utf-8"))
    hashes={r['start']:r['target_body_sha256'] for r in previous['records']}
    version=subprocess.check_output(['rustc','+1.95.0','--version'],text=True).strip()
    check(version=='rustc 1.95.0 (59807616e 2026-04-14)','compiler pin')
    rs=str((P/'formatter.rs').relative_to(ROOT))
    flags=['rustc','+1.95.0','--edition=2021','-C','opt-level=3','-C','lto=thin','-C','codegen-units=1','-C','link-arg=-Wl,--export-dynamic-symbol=expected_string',rs]
    with tempfile.TemporaryDirectory(dir=P,prefix='.replay-') as d:
        out=Path(d)/'formatter';subprocess.run(flags+['-o',str(out)],cwd=ROOT,check=True)
        built=Image(out.read_bytes());sym=next(s for s in built.elf.get_section_by_name('.symtab').iter_symbols() if s.name=='expected_string')
        check(any(r['start']==sym['st_value'] and r['end']==sym['st_value']+sym['st_size'] for r in eh_frame_records(built.raw)[1]),'source FDE extent')
        source=built.read(sym['st_value'],sym['st_size']);literal=built.read(built.relative(sym['st_value']+14),8)
        subprocess.run(flags+['-o',str(out)],cwd=ROOT,check=True)
        second=Image(out.read_bytes());sym2=next(s for s in second.elf.get_section_by_name('.symtab').iter_symbols() if s.name=='expected_string')
        check(second.read(sym2['st_value'],sym2['st_size'])==source,'two build body mismatch')
        test=Path(d)/'tests'
        subprocess.run(['rustc','+1.95.0','--edition=2021','--test',rs,'-o',str(test)],cwd=ROOT,check=True)
        tests=subprocess.check_output([str(test)],text=True)
        check('2 passed; 0 failed' in tests,'Rust tests')
        print(tests.strip())
    rows=[]; methods={}; helpers={}
    for r in prior['candidates']:
        a=r['start']; body=t.read(a,r['end']-a)
        check(fdes.get(a)==r['end'] and sha(body)==hashes[a],'reader full body/extent')
        check(body[109]==0xe8,'visit_u8 direct call')
        h=t.relative(a+110);check(fdes.get(h)==h+114,'visit_u8 full extent')
        hb=t.read(h,114);check(hb[32:35]==b'\x48\x8d\x05','expected vtable LEA')
        va=t.relative(h+35);m=vtable(t,va,fdes);mb=t.read(m,25)
        lit=t.relative(m+14);compare(source,mb,literal,t.read(lit,8))
        rows.append({'reader':hex(a),'visit_u8':hex(h),'vtable':hex(va),'method':hex(m),
                     'vtable_raw_hex':t.read(va,32).hex(),'method_relocation_slot':hex(va+24)})
        helpers[hex(h)]={'body_hex':hb.hex(),'sha256':sha(hb),'end':hex(h+114)}
        methods[hex(m)]={'body_hex':mb.hex(),'end':hex(m+25),'literal_address':hex(lit),
                         'literal_hex':t.read(lit,8).hex(),'raw_equal_bytes':sum(x==y for x,y in zip(source,mb)),
                         'normalized_equal_bytes':21,'mask':[14,15,16,17]}
    controls=[]
    def rejects(label,fn):
        try:fn()
        except (ValueError,KeyError):controls.append(label)
        else:raise ValueError('accepted corruption '+label)
    mb=bytes.fromhex(next(iter(methods.values()))['body_hex'])
    for i in list(range(14))+list(range(18,25)):
        damaged=bytearray(mb);damaged[i]^=1
        rejects('instruction byte '+str(i),lambda:compare(source,damaged,literal,literal))
    rejects('truncated body',lambda:compare(source,mb[:-1],literal,literal))
    rejects('extended body',lambda:compare(source,mb+b'\xcc',literal,literal))
    rejects('changed literal',lambda:compare(source,mb,literal,b'a strinG'))
    rejects('truncated literal',lambda:compare(source,mb,literal,b'a strin'))
    va=int(rows[0]['vtable'],16);m=t.rel[va+24]
    del t.rel[va+24];rejects('missing method relocation',lambda:vtable(t,va,fdes))
    t.rel[va+24]=m+1;rejects('interior method pointer',lambda:vtable(t,va,fdes));t.rel[va+24]=m
    rejects('shifted vtable',lambda:vtable(t,va+8,fdes))
    rejects('negative read',lambda:t.read(va,-1))
    check(len(rows)==12 and len(helpers)==3,'caller denominator')
    result={'target_sha256':prior['target_sha256'],'compiler':version,'prior_input_pins_unchanged':len(prior['files']),
            'source_body_hex':source.hex(),'source_literal_hex':literal.hex(),'two_build_bodies_equal':True,
            'readers':rows,'visit_u8_helpers':helpers,'formatters':methods,'controls':controls,
            'rust_tests_passed':2,'new_registered_windows':0}
    saved=P/'results.json'
    if saved.exists():check(json.loads(saved.read_text(encoding="utf-8"))==result,'saved results drift')
    else:saved.write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
    print(json.dumps({'reader_paths':len(rows),'visit_u8_helpers':len(helpers),'formatters':len(methods),
                      'controls_rejected':len(controls),'rust_tests_passed':2,'new_registered_windows':0},indent=2))
if __name__=='__main__':main()
