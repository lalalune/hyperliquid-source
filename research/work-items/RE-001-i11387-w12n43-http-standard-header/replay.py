#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline static comparison; never executes the captured ELF."""
import hashlib, io, json, os, re, struct, subprocess, tempfile
from pathlib import Path
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import CallFrameInfo, FDE
import capstone

P = Path(__file__).resolve().parent
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
MASK = set(range(3, 7)) | set(range(18, 22))

def check(condition, message):
    if not condition:
        raise ValueError(message)

def sha(data):
    return hashlib.sha256(data).hexdigest()

class Elf:
    def __init__(self, path, expected_sha=None):
        self.raw = Path(path).read_bytes()
        if expected_sha is not None:
            check(sha(self.raw) == expected_sha, 'target digest mismatch before ELF parsing')
        self.elf = ELFFile(io.BytesIO(self.raw))
        self.sections = [(s['sh_addr'], s.data()) for s in self.elf.iter_sections()
                         if s['sh_flags'] & 2 and s['sh_type'] != 'SHT_NOBITS']
    def read(self, addr, size):
        check(0 <= size <= 1000000, 'invalid size')
        for base, data in self.sections:
            if base <= addr and addr + size <= base + len(data):
                return data[addr-base:addr-base+size]
        raise ValueError('address outside file-backed allocation')
    def symbol(self, name):
        matches = self.elf.get_section_by_name('.symtab').get_symbol_by_name(name)
        check(matches and len(matches) == 1, 'unique symbol required')
        s = matches[0]
        return s['st_value'], s['st_size']
    def fde(self, start):
        h = self.elf.get_section_by_name('.eh_frame_hdr'); d = h.data()
        check(d[:4] == bytes.fromhex('011b033b'), 'unexpected EH header encoding')
        count = struct.unpack_from('<I', d, 8)[0]
        # Binary-search the real header; decode the selected FDE and its CIE.
        lo, hi = 0, count
        while lo < hi:
            mid = (lo+hi)//2
            addr = h['sh_addr'] + struct.unpack_from('<i', d, 12+8*mid)[0]
            if addr <= start: lo = mid+1
            else: hi = mid
        check(lo > 0, 'no preceding FDE')
        addr, off = struct.unpack_from('<ii', d, 12+8*(lo-1))
        eh = self.elf.get_section_by_name('.eh_frame')
        pos = h['sh_addr'] + off - eh['sh_addr']
        cfi = CallFrameInfo(io.BytesIO(eh.data()), eh['sh_size'], eh['sh_addr'],
                            self.elf.get_dwarf_info().structs, for_eh_frame=True)
        fde = cfi._parse_entry_at(pos)
        check(isinstance(fde, FDE), 'not FDE')
        check(fde['initial_location'] == h['sh_addr']+addr, 'EH index disagrees')
        check(fde['initial_location'] <= start < fde['initial_location']+fde['address_range'], 'outside FDE')
        return fde, pos, eh.data()[pos:pos+fde['length']+4]

def normalized(body):
    return bytes(0 if i in MASK else b for i,b in enumerate(body))

def tables(elf, addr, body, count):
    check(len(body) == 30, 'wrong complete body extent')
    lp = addr+7+struct.unpack_from('<i', body, 3)[0]
    sp = addr+22+struct.unpack_from('<i', body, 18)[0]
    lens = elf.read(lp, count*8); offsets = elf.read(sp, count*4)
    strings = []
    for i in range(count):
        n = struct.unpack_from('<Q', lens, 8*i)[0]
        check(0 < n < 128, 'invalid string length')
        ptr = sp+struct.unpack_from('<i', offsets, 4*i)[0]
        strings.append(elf.read(ptr, n))
    return lp, sp, lens, offsets, strings

def equivalent(ref_body, ref_strings, elf, addr, body, count):
    check(len(body) == len(ref_body) == 30, 'extent differs')
    check(normalized(body) == normalized(ref_body), 'instructions differ')
    result = tables(elf, addr, body, count)
    check(result[4] == ref_strings, 'ordered string table differs')
    return result

def rejected(name, fn):
    try: fn()
    except (ValueError, struct.error, UnicodeError):
        print('REJECTED', name, flush=True)
        return
    raise AssertionError('control unexpectedly accepted: '+name)

def run(args):
    return subprocess.run(args, check=True, text=True, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE).stdout.strip()

def alternate(names):
    return ('#[derive(Clone,Copy)] #[repr(u8)] pub enum Header {'+
            ','.join('H'+str(i) for i in range(len(names)))+'}\n'+
            '#[no_mangle] #[inline(never)] pub fn header_name(h:Header)-> &\'static str {match h {'+
            ','.join('Header::H'+str(i)+'=>'+json.dumps(s) for i,s in enumerate(names))+
            '}}\nfn main(){std::hint::black_box(header_name(std::hint::black_box(Header::H0)));}\n')

class Overlay:
    def __init__(self, elf, where, value): self.elf,self.where,self.value=elf,where,value
    def read(self, addr, n):
        b=bytearray(self.elf.read(addr,n))
        for i in range(n):
            if self.where <= addr+i < self.where+len(self.value): b[i]=self.value[addr+i-self.where]
        return bytes(b)

def main():
    manifest=P/'MANIFEST.sha256'
    if manifest.exists():
        for line in manifest.read_text().splitlines():
            digest, name=line.split('  ',1)
            check(sha((P/name).read_bytes())==digest, 'packet manifest mismatch: '+name)
    target = Path(os.environ.get('NODE115_ELF', 'artifacts/node/115/hl-node')).resolve()
    e = Elf(target, SHA)
    check(sha(e.raw) == SHA, 'target digest mismatch')
    record = json.loads((P/'target.json').read_text())
    check(record['target_sha256'] == SHA, 'record digest mismatch')
    addr = int(record['start'],16); body = e.read(addr,record['length'])
    check(body.hex() == record['body_hex'] and sha(body)==record['body_sha256'], 'body record mismatch')
    fde,pos,fb = e.fde(addr)
    check(fde['initial_location']==addr and fde['address_range']==30, 'complete extent mismatch')
    check(pos==record['fde_section_offset'] and fb.hex()==record['fde_hex'], 'FDE record mismatch')
    rows = json.loads((P/'headers.json').read_text())['records']
    excerpt=(P/'source-excerpt.txt').read_text()
    extracted=re.findall(r'\((\w+), (\w+), b"([^"]+)"\);',excerpt)
    check([list(r) for r in extracted]==rows, 'source excerpt/order mismatch')
    names = [r[2] for r in rows]
    ref = tables(e,addr,body,len(names))
    check(ref[4]==[s.encode() for s in names], 'public source order differs')
    check(ref[4]==[r['text'].encode() for r in record['strings']], 'target fixture differs')
    check(hex(ref[0])==record['length_table'] and hex(ref[1])==record['offset_table'], 'table address mismatch')
    for i,r in enumerate(record['strings']):
        check(r['index']==i and r['length']==len(ref[4][i]), 'string extent mismatch')
        check(int(r['address'],16)==ref[1]+struct.unpack_from('<i',ref[3],i*4)[0], 'string pointer mismatch')
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    print('target_sha256',SHA, flush=True)
    print('rustc',run(['rustc','--version']), flush=True)
    print('python',run(['python3','--version']), flush=True)
    print('binutils',run(['objdump','--version']).splitlines()[0], flush=True)
    import elftools
    print('capstone',capstone.__version__,'pyelftools',elftools.__version__, flush=True)
    print('complete_fde',hex(addr),fde['address_range'],'raw',body.hex(), flush=True)
    for ins in md.disasm(body,addr): print(' '.join([hex(ins.address),ins.bytes.hex(),ins.mnemonic,ins.op_str]).rstrip(), flush=True)
    print('length_table_sha256',sha(ref[2]),'offset_table_sha256',sha(ref[3]), flush=True)
    print('ordered_strings_sha256',sha(b'\0'.join(ref[4])), flush=True)
    # Validate each candidate E8 against instruction boundaries from its enclosing FDE.
    for call in record['candidate_direct_calls']:
        call=int(call,16); cf,_,_=e.fde(call); ca=cf['initial_location']
        decoded=list(md.disasm(e.read(ca,cf['address_range']),ca))
        matches=[ins for ins in decoded if ins.address==call]
        check(len(matches)==1 and matches[0].mnemonic=='call' and matches[0].op_str==hex(addr),'xref is not a direct call')
        print('verified_incoming_call',hex(call),'enclosing_fde',hex(ca), flush=True)
    scratch=P/'.scratch'; scratch.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='replay-',dir=scratch) as tmp:
        tmp=Path(tmp)
        check('1.95.0' in run(['rustc','--version']), 'requires pinned rustc 1.95.0')
        probe=tmp/'probe'
        flags=['rustc','--edition=2021','-O','-C','panic=abort']
        run(flags+[str(P/'probe.rs'),'-o',str(probe)])
        pe=Elf(probe); pa,pn=pe.symbol('header_name'); pb=pe.read(pa,pn)
        result=equivalent(body,ref[4],pe,pa,pb,len(names))
        print('candidate_complete_body',pn,pb.hex(),'raw_equal',pb==body, flush=True)
        print('normalization_byte_offsets',sorted(MASK), flush=True)
        print('PASS complete normalized leaf and all ordered table strings; no helper calls', flush=True)
        testbin=tmp/'tests'
        run(['rustc','--edition=2021','-O','--test',str(P/'probe.rs'),'-o',str(testbin)])
        print(run([str(testbin),'--test-threads=1']), flush=True)
        for label, ns in [('uppercase_headers',[s.upper() for s in names]),
                          ('reversed_header_order',names[::-1]),
                          ('http_methods',['GET','HEAD','POST','PUT','DELETE','CONNECT','OPTIONS','TRACE','PATCH'])]:
            rs=tmp/(label+'.rs'); rs.write_text(alternate(ns)); out=tmp/label
            run(flags+[str(rs),'-o',str(out)])
            ae=Elf(out); aa,an=ae.symbol('header_name'); ab=ae.read(aa,an)
            print('alternative',label,'extent',an,'raw',ab.hex(), flush=True)
            rejected(label,lambda:equivalent(body,ref[4],ae,aa,ab,len(ns)))
        for i in range(len(pb)):
            if i not in MASK:
                damaged=bytearray(pb); damaged[i]^=1
                rejected('instruction_byte_'+str(i),lambda:equivalent(body,ref[4],pe,pa,damaged,len(names)))
        for label,where in [('length',result[0]),('relative_offset',result[1]),
                             ('string',result[1]+struct.unpack_from('<i',result[3])[0])]:
            damaged=Overlay(pe,where,bytes([pe.read(where,1)[0]^1]))
            rejected(label,lambda:equivalent(body,ref[4],damaged,pa,pb,len(names)))
        for i in (3,18):
            damaged=bytearray(pb); damaged[i]^=1
            rejected('RIP_displacement_'+str(i),lambda:equivalent(body,ref[4],pe,pa,damaged,len(names)))
        rejected('truncated_extent',lambda:equivalent(body,ref[4],pe,pa,pb[:-1],len(names)))
        rejected('wrong_target_digest',lambda:check(sha(e.raw)==('0'*64),'digest mismatch'))
    print('PASS replay; static target inspection only; no version/gate/coverage claim', flush=True)

if __name__=='__main__': main()
