#!/usr/bin/env python3
"""MIT. Static, offline staking CIE/FDE comparison; never executes ELF inputs."""
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SOURCE = 'research/work-items/RE-008-node115-consensus-staking-logic-byte-matches/fmt_pic.rs'
TARGET = 'artifacts/node/115/hl-node'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
CASES = [(0x241fce0, 'fmt_ref_cvalidator'), (0x53d52c0, 'fmt_ref_cvalidator'), (0x53d5310, 'fmt_ref_csigner')]
FLAGS = ['--edition=2021', '--crate-type=rlib', '--crate-name', 'cs_fmt_pic', '-C', 'opt-level=3', '-C', 'overflow-checks=yes', '-C', 'relocation-model=pic', '-C', 'lto=off', '--emit=obj']

def sha(b): return hashlib.sha256(b).hexdigest()
def check(b, msg):
    if not b: raise ValueError(msg)
def u32(b, p): return struct.unpack_from('<I', b, p)[0]
def i32(b, p): return struct.unpack_from('<i', b, p)[0]
def records(b):
    p = 0
    while p < len(b):
        n = u32(b, p)
        if not n: break
        check(n != 0xffffffff and p+4+n <= len(b), 'bounded DWARF32 record')
        yield p, b[p:p+4+n]
        p += 4+n

def diffs(a, b):
    check(len(a) == len(b), 'equal extents required')
    return [i for i, (x,y) in enumerate(zip(a,b)) if x != y]
def normalize(b, mask):
    b = bytearray(b)
    for i in mask: b[i] = 0
    return bytes(b)
def command(args): return subprocess.check_output(args, cwd=ROOT, text=True).strip()

def measure():
    data = (ROOT / TARGET).read_bytes()
    check(sha(data) == DIGEST, 'target SHA-256')
    target = ELFFile(io.BytesIO(data))
    te = target.get_section_by_name('.eh_frame'); tb = te.data()
    frames = {}; cies = {}
    for off, raw in records(tb):
        if u32(raw,4) == 0: cies[off] = raw
        else:
            start = te['sh_addr'] + off + 8 + i32(raw,8)
            if start in dict(CASES): frames[start] = (off, raw)
    check(len(frames) == 3, 'three selected target FDEs')
    hdr = target.get_section_by_name('.eh_frame_hdr'); hb = hdr.data()
    check(hb[:4] == bytes([1,27,3,59]), 'header encodings')
    entries = {}
    for i in range(u32(hb,8)):
        p = 12+8*i
        start = hdr['sh_addr'] + i32(hb,p)
        if start in dict(CASES): entries[start] = (p, hdr['sh_addr']+i32(hb,p+4))
    with tempfile.TemporaryDirectory(prefix='.build-', dir=HERE) as tmp:
        objpath = Path(tmp)/'candidate.o'
        cmd = ['rustc', '+1.95.0'] + FLAGS + [SOURCE, '-o', str(objpath)]
        subprocess.run(cmd, cwd=ROOT, check=True, capture_output=True)
        objdata = objpath.read_bytes()
        subprocess.run(cmd, cwd=ROOT, check=True, capture_output=True)
        check(objdata == objpath.read_bytes(), 'two builds byte-identical')
    obj = ELFFile(io.BytesIO(objdata)); symtab = obj.get_section_by_name('.symtab')
    oe = obj.get_section_by_name('.eh_frame'); ob = oe.data()
    oeidx = next(i for i,s in enumerate(obj.iter_sections()) if s.name == '.eh_frame')
    relocs = {}
    for sec in obj.iter_sections():
        if sec['sh_type'] == 'SHT_RELA':
            relocs[sec['sh_info']] = list(sec.iter_relocations())
    frels = {r['r_offset']:r for r in relocs[oeidx]}
    ocies = {}; oframes = {}
    for off, raw in records(ob):
        if u32(raw,4) == 0: ocies[off] = raw
        else:
            r = frels[off+8]; sym = symtab.get_symbol(r['r_info_sym'])
            check(r['r_info_type'] == 2 and u32(raw,8) == 0, 'PC32 initial location')
            oframes[sym['st_shndx']] = (off,raw,r,sym)
    rows = []
    for start, token in CASES:
        hits = [s for s in symtab.iter_symbols() if s['st_info']['type'] == 'STT_FUNC' and token in s.name]
        check(len(hits) == 1, 'unique compiled symbol')
        sym = hits[0]; idx = sym['st_shndx']; body = obj.get_section(idx).data()
        check(sym['st_value'] == 0 and sym['st_size'] == len(body) == 71, 'whole function extent')
        ts = target.get_section_by_name('.text'); toff = ts['sh_offset'] + start-ts['sh_addr']
        original = data[toff:toff+len(body)]
        mask = []; reloc_rows = []
        for r in relocs.get(idx, []):
            check(r['r_info_type'] in [2,4,9,41,42], 'known four-byte relocation')
            p = r['r_offset']; check(p+4 <= len(body), 'relocation within body')
            mask.extend(range(p,p+4)); rs = symtab.get_symbol(r['r_info_sym'])
            reloc_rows.append(dict(offset=p, width=4, type=r['r_info_type'], addend=r['r_addend'], symbol=rs.name,
                                   symbol_section=rs['st_shndx'], target_pc_relative_destination=hex(start+p+4+i32(original,p))))
        check(normalize(original,mask) == normalize(body,mask), 'body binding outside ELF relocations')
        off,traw = frames[start]; coff = off+4-u32(traw,4); tcie = cies[coff]
        oo,oraw,rel,fsym = oframes[idx]; ocoff = oo+4-u32(oraw,4); ocie = ocies[ocoff]
        check(rel['r_addend'] + fsym['st_value'] == 0, 'object FDE begins at selected symbol')
        # zR means FDE encoding only: no L (LSDA) or P (personality).
        check(tcie[8:12] == ocie[8:12] == b'\x01zR\0', 'CIE v1 zR only')
        check(tcie[12:17] == ocie[12:17] == bytes([1,120,16,1,27]), 'CIE alignments, return register, pcrel sdata4')
        check(traw[16] == oraw[16] == 0, 'zero FDE augmentation bytes')
        check(u32(traw,12) == u32(oraw,12) == len(body), 'FDE ranges bind full body')
        fmask = list(range(4,12))
        equal = normalize(traw,fmask) == normalize(oraw,fmask)
        check(equal and tcie == ocie, 'normalized FDE and raw CIE equal')
        hp,hfde = entries[start]
        check(hfde == te['sh_addr']+off, 'header points to selected FDE')
        bad = bytearray(oraw); bad[17] ^= 1
        check(normalize(traw,fmask) != normalize(bad,fmask), 'CFI corruption rejected')
        bad = bytearray(oraw); bad[12] ^= 1
        check(normalize(traw,fmask) != normalize(bad,fmask), 'range corruption rejected')
        bad = bytearray(ocie); bad[13] ^= 1
        check(tcie != bad, 'CIE corruption rejected')
        pos = next(i for i in range(len(body)) if i not in mask)
        bad = bytearray(body); bad[pos] ^= 1
        check(normalize(original,mask) != normalize(bad,mask), 'body corruption rejected')
        rows.append(dict(target_va=hex(start), target_file_offset=hex(toff), symbol=sym.name, component='staking',
          body=dict(size=71, target_hex=original.hex(), object_hex=body.hex(), raw_difference_offsets=diffs(original,body),
                    normalized_equal=True, mask_offsets=mask, relocations=reloc_rows),
          fde=dict(target_section_offset=hex(off), target_va=hex(te['sh_addr']+off), target_file_offset=hex(te['sh_offset']+off),
                   object_section_offset=hex(oo), target_hex=traw.hex(), object_hex=oraw.hex(),
                   raw_difference_offsets=diffs(traw,oraw), normalization_offsets=fmask, normalized_equal=equal,
                   range=71, augmentation_length=0, cfi_with_padding_hex=traw[17:].hex(),
                   object_initial_location_relocation=dict(type=rel['r_info_type'], addend=rel['r_addend'], symbol=fsym.name, section=fsym['st_shndx'])),
          cie=dict(target_section_offset=hex(coff), object_section_offset=hex(ocoff), target_hex=tcie.hex(), object_hex=ocie.hex(), raw_equal=tcie==ocie,
                   augmentation='zR', lsda_present=False, personality_present=False),
          hdr=dict(section_offset=hex(hp), raw_entry_hex=hb[hp:hp+8].hex(), resolved_fde=hex(hfde)),
          controls_rejected=['CFI bit flip','range bit flip','CIE data-alignment bit flip','unmasked code bit flip']))
    return dict(target=dict(path=TARGET,sha256=DIGEST),source=dict(path=SOURCE,sha256=sha((ROOT/SOURCE).read_bytes())),
                tools=dict(rustc=command(['rustc','+1.95.0','-vV']), python=sys.version.split()[0],pyelftools=elftools.__version__,
                           readelf=command(['readelf','--version']).splitlines()[0]),
                compile_command=['rustc','+1.95.0']+FLAGS+[SOURCE,'-o','$BUILD/candidate.o'],
                compiled_object_sha256=sha(objdata), two_builds_identical=True,
                summary=dict(functions=3,code_bytes=213,normalized_equal_fdes=3,raw_equal_fdes=sum(not r['fde']['raw_difference_offsets'] for r in rows),
                             raw_equal_cies=3,lsdas_present=0,controls_rejected=12), records=rows)

def main():
    result = measure(); path = HERE/'measurements.json'
    if sys.argv[1:] == ['--write']: path.write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
    else:
        check(not sys.argv[1:], 'usage: replay.py [--write]')
        check(json.loads(path.read_text(encoding="utf-8")) == result, 'fresh results equal committed measurements')
    print(json.dumps(result['summary'],sort_keys=True))
if __name__ == '__main__': main()
