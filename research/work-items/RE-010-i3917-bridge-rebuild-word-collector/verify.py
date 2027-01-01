#!/usr/bin/env python3
"""Static, held-out operand placement for the shared bridge word collector.

Reads the captured ELF only; never executes or emulates it. The historical
compiler body is retained unchanged. Fresh minimal builds are negative controls.
"""
import bisect
import hashlib
import io
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile
import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
from fde_extents import eh_frame_records

PIN = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x169bf30, 0x169c18a
OLD = ROOT / 'research/work-items/RE-005-node115-domain-separator'
BUILD = ROOT / 'work/worker32/collector'


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def only(xs, reason):
    xs = list(xs)
    need(len(xs) == 1, f'{reason}: expected unique, found {len(xs)}')
    return xs[0]


class Image:
    def __init__(self, blob):
        self.blob = blob
        self.elf = ELFFile(io.BytesIO(blob))
        self.sections = list(self.elf.iter_sections())
        self.rel = list(self.elf.get_section_by_name('.rela.dyn').iter_relocations())

    def get(self, va, n):
        for s in self.sections:
            if s['sh_type'] != 'SHT_NOBITS' and s['sh_addr'] <= va and va+n <= s['sh_addr']+s['sh_size']:
                at = s['sh_offset'] + va - s['sh_addr']
                return self.blob[at:at+n]
        raise ValueError('unmapped VA')

    def relative_slot(self, callee):
        return only((r['r_offset'] for r in self.rel if r['r_info_type'] == 8 and r['r_addend'] == callee), 'GOT slot')

    def import_slot(self, name, secname='.rela.dyn', kind=6):
        sec = self.elf.get_section_by_name(secname)
        syms = self.elf.get_section(sec['sh_link'])
        return only((r['r_offset'] for r in sec.iter_relocations()
                     if r['r_info_type'] == kind and syms.get_symbol(r['r_info_sym']).name == name), 'import slot')

    def data_candidates(self, raw):
        s = self.elf.get_section_by_name('.rodata')
        b = s.data()
        hits = []
        pos = b.find(raw)
        while pos >= 0:
            hits.append(s['sh_addr']+pos)
            pos = b.find(raw, pos+1)
        return hits

    def unique_data(self, raw):
        return only(self.data_candidates(raw),'rodata content')


def fresh(folder):
    matches = []
    for p in folder.glob('bridge_word_collector.bridge_word_collector.*.o'):
        e = ELFFile(io.BytesIO(p.read_bytes()))
        for s in e.get_section_by_name('.symtab').iter_symbols():
            if '9from_iter' in s.name and s['st_info']['type'] == 'STT_FUNC' and s['st_size']:
                matches.append((e, s))
    e, s = only(matches, 'fresh FromIterator body')
    sec = e.get_section(s['st_shndx'])
    need(s['st_value'] == 0 and s['st_size'] == sec['sh_size'], 'complete fresh function section')
    relsec = e.get_section_by_name('.rela'+sec.name)
    syms = e.get_section(relsec['sh_link'])
    data = {}
    for r in relsec.iter_relocations():
        sym = syms.get_symbol(r['r_info_sym'])
        if r['r_info_type'] == 2:
            target = e.get_section(sym['st_shndx'])
            if target.name.startswith('.rodata'):
                data['literal'] = target.data()
            else:
                data['location'] = target.data()
                rr = only(e.get_section_by_name('.rela'+target.name).iter_relocations(), 'Location path relocation')
                need(rr['r_info_type'] == 1 and rr['r_offset'] == 0, 'Location path pointer')
                path_sym = syms.get_symbol(rr['r_info_sym'])
                data['path'] = e.get_section(path_sym['st_shndx']).data()[rr['r_addend']:rr['r_addend']+94]
    need(data['literal'] == b'capacity overflow', 'compiler literal')
    need(struct.unpack('<QQII', data['location']) == (0,94,57,18), 'compiler Location')
    need(len(data['path']) == 94 and data['path'].endswith(b'library/alloc/src/vec/spec_from_iter_nested.rs'), 'compiler source path')
    return sec.data(), data


def place(body, fields):
    out = bytearray(body)
    seen = set()
    for r in fields:
        p = r['offset']
        need(0 <= p and p+4 <= len(body), 'relocation extent')
        need(not seen.intersection(range(p,p+4)), 'overlapping relocation')
        seen.update(range(p,p+4))
        need(body[p:p+4] == bytes(4), 'nonempty object field')
        struct.pack_into('<i',out,p,r['destination']+r['addend']-(START+p))
    return bytes(out)


def rejects(fn, *args):
    try:
        fn(*args)
    except (ValueError,struct.error):
        return
    raise AssertionError('negative control accepted')


def check_equal(body, fields, target):
    need(place(body,fields) == target, 'full placed body mismatch')


def main():
    blob = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    need(sha(blob) == PIN, 'target digest')
    _, fdes = eh_frame_records(blob, sections(blob))
    fde = only((f for f in fdes if f['start'] == START), 'collector FDE')
    need(fde['end'] == END, 'full FDE extent')
    # All binding reads below use an image whose entire compared FDE is blank.
    original = Image(blob)
    off = only((s['sh_offset']+START-s['sh_addr'] for s in original.sections
                if s.name == '.text'), 'text offset')
    held = bytearray(blob)
    held[off:off+END-START] = bytes(END-START)
    image = Image(bytes(held))
    old = json.loads((OLD/'records.json').read_text())
    row = only((r for r in old['records'] if r['start'] == START), 'retained compiler body')
    all_source = bytes.fromhex((OLD/'rebuilt.hex').read_text())
    body = all_source[row['source_offset']:row['source_offset']+END-START]
    need(sha(body) == row['source_body_sha256'], 'retained source digest')
    first, data = fresh(BUILD/'1')
    second, data2 = fresh(BUILD/'2')
    need((first,data) == (second,data2), 'two fresh builds differ')
    # Symbols below were identified in disjoint registered allocator/core windows.
    # They are not read from the held-out collector's instruction operands.
    helpers = {'_rjem_malloc':0x6355830, '_rjem_sdallocx':0x635de30,
               '12handle_error':0x141e264, '9panic_fmt':0x1680e80}
    registry = json.loads((ROOT/'research/byte-windows.json').read_text())
    windows = list(registry['windows'])
    for shard in registry['shards']:
        windows.extend(json.loads((ROOT/shard).read_text())['windows'])
    helper_evidence = []
    for symbol, va in helpers.items():
        rows = [w for w in windows if w['start'] == va and w.get('target') == 'node115']
        need(rows, 'missing independently registered helper')
        w = rows[0]
        need(sha(image.get(va,w['end']-va)) == w['target_body_sha256'], 'helper digest')
        need(any(f['start']==va and f['end']==w['end'] for f in fdes), 'helper FDE')
        helper_evidence.append({'symbol':symbol, 'start':va,'end':w['end'],
                                'window':w['id'],'sha256':w['target_body_sha256']})
    path = image.unique_data(data['path'])
    locations = []
    for r in image.rel:
        if r['r_info_type']==8 and r['r_addend']==path:
            try:
                if image.get(r['r_offset']+8,16)==data['location'][8:]:locations.append(r['r_offset'])
            except ValueError:
                pass
    need(len(locations)==3,'three duplicate compiler Location records')
    location = min(locations)  # candidate ordering only; never an identity prediction
    # Record disjoint panic peers, but do not use their pool choices as a
    # prediction: duplicate literal and Location records remain ambiguous.
    sec = image.elf.get_section_by_name('.text')
    text = image.get(sec['sh_addr'],sec['sh_size'])
    starts = sorted({f['start'] for f in fdes})
    ends = {f['start']:f['end'] for f in fdes}
    panic_slot = image.relative_slot(helpers['9panic_fmt'])
    peers = []
    pos = text.find(b'\x48\x8d\x15')
    while pos >= 0:
        va = sec['sh_addr']+pos
        if va+7+struct.unpack_from('<i',text,pos+3)[0] in locations:
            start = starts[bisect.bisect_right(starts,va)-1]
            end = ends[start]
            if start != START and pos>=7 and text[pos-7:pos-4] == b'\x48\x8d\x3d':
                candidate = va+struct.unpack_from('<i',text,pos-4)[0]
                suffix = image.get(va+7,11)
                if (image.get(candidate,len(data['literal'])) == data['literal'] and
                    suffix[:7] == b'\xbe\x23\x00\x00\x00\xff\x15' and
                    va+18+struct.unpack_from('<i',suffix,7)[0] == panic_slot):
                    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
                    ins=list(md.disasm(image.get(start,end-start),start))
                    need(any(i.address==va-7 and i.mnemonic=='lea' for i in ins), 'peer instruction boundary')
                    peers.append({'start':start,'end':end,'xref':va,'literal':candidate,
                                  'sha256':sha(image.get(start,end-start)),
                                  'sequence':image.get(va-7,25).hex()})
        pos=text.find(b'\x48\x8d\x15',pos+1)
    need(len(peers)>=2,'two disjoint panic peers required')
    literals=image.data_candidates(data['literal'])
    need(len(literals)==16,'sixteen matching literal locations')
    literal=min(literals)  # candidate ordering, not a prediction
    resume_slot = image.import_slot('_Unwind_Resume','.rela.plt',7)
    plt = image.elf.get_section_by_name('.plt')
    stubs = []
    for i in range(0,len(plt.data())-5):
        if plt.data()[i:i+2] == b'\xff\x25':
            va = plt['sh_addr']+i
            if va+6+struct.unpack_from('<i',plt.data(),i+2)[0] == resume_slot:stubs.append(va)
    resume = only(stubs,'unwind PLT stub')
    fields = []
    for r in row['relocations']:
        # Explicitly discard all prior target-derived destination/callee/data fields.
        field = {k:r[k] for k in ('offset','kind','addend','symbol','section')}
        symbol = r['symbol']
        if r['kind']==2:
            dest = literal if r['section'].startswith('.rodata.') else location
            basis = ('UNRESOLVED: sixteen occurrences of compiler literal' if r['section'].startswith('.rodata.') else 'UNRESOLVED: three identical full Location records')
        elif symbol=='memcpy':
            dest = image.import_slot(symbol); basis = 'GLOB_DAT symbol'
        elif symbol=='_Unwind_Resume':
            dest = resume; basis = 'JUMP_SLOT symbol and PLT stub'
        else:
            va = only((v for k,v in helpers.items() if k in symbol), 'helper symbol')
            dest = image.relative_slot(va); basis = 'disjoint helper FDE and unique RELATIVE GOT slot'
        field.update(destination=dest,basis=basis)
        fields.append(field)
    target = original.get(START,END-START)
    need(len(body)==602 and len(fields)==10, 'retained body and relocation denominator')
    ambiguous=[r for r in fields if r['kind']==2]
    need(len(ambiguous)==2,'two unresolved data fields')
    masks={i for r in ambiguous for i in range(r['offset'],r['offset']+4)}
    candidates=[]
    for lit in sorted(literals):
        for loc in sorted(locations):
            fs=[dict(r,destination=lit if r['section'].startswith('.rodata.') else loc)
                if r['kind']==2 else dict(r) for r in fields]
            linked=place(body,fs)
            differences=[i for i,(a,b) in enumerate(zip(linked,target)) if a!=b]
            need(all(i in masks for i in differences),'independent call binding mismatch')
            candidates.append({'literal':lit,'location':loc,'raw_equal_bytes':602-len(differences),
                               'difference_offsets':differences})
    exact=only((r for r in candidates if not r['difference_offsets']), 'conditional exact match')
    # Target-selected data destinations are retained solely as a CONDITIONAL
    # comparison, not as source-predicted raw identity.
    fields=[dict(r,destination=exact['literal'] if r['section'].startswith('.rodata.') else exact['location'])
            if r['kind']==2 else dict(r) for r in fields]
    check_equal(body,fields,target)
    # Cross-reference chain remains strictly in ABI encoding (no hash execution).
    cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    instructions=list(cs.disasm(target,START))
    need(sum(i.size for i in instructions)==602,'complete instruction decoding')
    boundaries={i.address for i in instructions}
    branches=[]
    for ins in instructions:
        if ins.mnemonic.startswith('j'):
            destination=int(ins.op_str,16)
            need(destination in boundaries,'branch leaves validated body or enters instruction')
            branches.append({'from':ins.address,'to':destination})
    need(instructions[-1].mnemonic=='call' and any(i.mnemonic=='ret' for i in instructions),'return and unwind terminators')
    xrefs=[]
    for a,b,dest in [(0x4302cd0,0x4302e41,0x169e350),(0x169e350,0x169e59b,START)]:
        need(any(f['start']==a and f['end']==b for f in fdes),'caller FDE')
        for ins in cs.disasm(original.get(a,b-a),a):
            if ins.mnemonic=='call' and ins.bytes[0]==0xe8 and ins.address+ins.size+struct.unpack('<i',ins.bytes[1:])[0]==dest:
                xrefs.append({'from':ins.address,'to':dest,'bytes':bytes(ins.bytes).hex()})
            if ins.mnemonic=='call' and ins.bytes[:2]==b'\xff\x15':
                slot=ins.address+ins.size+struct.unpack('<i',ins.bytes[2:])[0]
                if any(r['r_offset']==slot and r['r_info_type']==8 and r['r_addend']==dest for r in image.rel):
                    xrefs.append({'from':ins.address,'to':dest,'slot':slot,'bytes':bytes(ins.bytes).hex()})
    need(len(xrefs)==2,'ABI caller chain')
    for r in fields:
        for delta in (-1,1):
            changed=[dict(f) for f in fields]
            changed[fields.index(r)]['destination']+=delta
            rejects(check_equal,body,changed,target)
    changed=bytearray(body);changed[0]^=1
    rejects(check_equal,bytes(changed),fields,target)
    rejects(check_equal,body[:-1],fields,target)
    rejects(place,body,fields+[fields[0]])
    rejects(place,body,fields+[dict(fields[0],offset=602)])
    rejects(need,sha(blob[:-1])==PIN,'truncated target digest')
    # No target bytes copied into output: only compiler bytes + RELA expressions.
    placed=place(body,fields)
    result={'target_sha256':PIN,'start':START,'end':END,'file_offset':off,
            'source_sha256':sha(body),'placed_sha256':sha(placed),'fde':fde,
            'source_origin':'RE-005-node115-domain-separator/rebuilt.hex offset 4110',
            'raw_object_equal_bytes':sum(a==b for a,b in zip(body,target)),
            'independently_resolved_bytes':594,'remaining_masks':[[r['offset'],4] for r in ambiguous],
            'conditional_location_candidates':candidates,'relocation_bytes':40,'relocations':fields,
            'helper_evidence':helper_evidence,'xrefs':xrefs,'cfg_branches':branches,'instruction_count':len(instructions),
            'compiler_location':{'candidate_addresses':sorted(locations),'path_address':path,'path':data['path'].decode(),'line':57,'column':18},
            'literal_candidate_addresses':sorted(literals),'literal_peers':peers,'negative_controls':25,
            'fresh_build':{'length':len(first),'sha256':sha(first),'two_build_equal':True,
                           'target_length':602,'extent_match':len(first)==602,
                           'status':'unmatched; minimal FromIterator wrapper is not the retained specialization'}}
    need(len(first)!=602,'negative fresh build unexpectedly matches extent')
    outputs={'records.json':json.dumps(result,indent=2, sort_keys=True)+'\n','conditional-placed.hex':placed.hex()+'\n','fresh.hex':first.hex()+'\n'}
    for name,value in outputs.items():
        if '--write' in sys.argv:(HERE/name).write_text(value)
        need((HERE/name).read_text()==value,'stale '+name)
    print(f'node115 {PIN}: retained compiler body 562/602 raw; independent placement 594/594 outside TWO unresolved data fields (8 bytes); 8/10 fields; 25 rejection controls')
    print(f'fresh minimal Rust collector: {len(first)}/602 bytes, two identical builds, extent mismatch retained')
    print('No target execution; no gates or new first-party-byte claim.')


if __name__=='__main__':main()
