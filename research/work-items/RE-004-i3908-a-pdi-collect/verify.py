"""Retain an unmatched independent #115 range collector; never grants credit."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare, require
from fde_extents import fde_extents
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x22b3160, 0x22b3298
TARGET_REFS = [(77, 0x64df498), (97, 0x64df480), (234, 0x64443f0),
               (240, 0x64df870), (249, 0x64443f0), (255, 0x64df520),
               (274, 0x64df498), (300, 0x64df4a0), (308, 0x63f0a50)]
ROLES = ['raw_vec12handle_error', '_rjem_malloc', 'anon.', 'panic_const_mul_overflow',
         'anon.', 'panic_const_add_overflow', 'raw_vec12handle_error', '_rjem_sdallocx', '_Unwind_Resume']
def _strict_object_pairs_226_0334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def digest(b): return hashlib.sha256(b).hexdigest()

def extract(release):
    hits = []
    for path in sorted((release / 'deps').glob('assets_a_pdi_bin-*.o')):
        with path.open('rb') as f:
            if f.read(4) != b'\x7fELF': continue
            f.seek(0)
            elf = ELFFile(f)
            syms = elf.get_section_by_name('.symtab')
            for sym in syms.iter_symbols():
                if sym['st_info']['type'] != 'STT_FUNC' or not sym['st_size'] or 'SpecFromIterNested' not in sym.name: continue
                sec = elf.get_section(sym['st_shndx'])
                require(sym['st_value'] == 0 and sym['st_size'] == sec.data_size, 'whole section')
                rows, names = [], []
                for r in elf.get_section_by_name('.rela'+sec.name).iter_relocations():
                    rows.append(dict(offset=r['r_offset'], width=4, kind=r['r_info_type'], addend=r['r_addend']))
                    names.append(syms.get_symbol(r['r_info_sym']).name)
                hits.append((sec.data(), dict(symbol=sym.name, relocations=rows, symbols=names)))
    require(len(hits) == 1, 'ambiguous or absent collector; use a clean build directory')
    return hits[0]

def inspect(data, body, meta):
    require(digest(data) == SHA, 'wrong target digest')
    target = data[START-4096:END-4096]
    _, fdes, _ = fde_extents(data)
    fde, = [f for f in fdes if f['start'] == START]
    require(fde['end'] == END, 'target extent')
    require(len(body) == 312, 'compiled extent')
    require(body[0x90:0xb6] == target[0x90:0xb6], 'arithmetic loop changed')
    for off, dest in TARGET_REFS:
        require(START+off+4+struct.unpack_from('<i', target, off)[0] == dest, 'target reference')
    require(len(meta['symbols']) == len(ROLES), 'reference count')
    for name, role in zip(meta['symbols'], ROLES): require(role in name, 'source reference')
    result = compare(body, target, meta['relocations'])
    require(not result['relocation_qualified'], 'partial status changed; review required')
    require(result['raw_equal_bytes'] == 233 and len(result['non_relocation_difference_offsets']) == 43, 'residual changed')
    return dict(sha256=SHA, start=START, end=END, fde=fde,
                target_sha256=digest(target), compiled_sha256=digest(body),
                comparison=result, target_references=TARGET_REFS,
                source=meta, status='unmatched; no window or identity credit')

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--generate',type=Path);ap.add_argument('--rebuild',action='store_true');args=ap.parse_args()
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(digest(data)==SHA,'wrong target digest')
    if args.generate:
        body,meta=extract(args.generate)
        records=inspect(data,body,meta)
        (HERE/'body.bin').write_bytes(body)
        (HERE/'records.json').write_text(json.dumps(records,indent=2)+'\n')
    records=json.loads((HERE/'records.json').read_text(), object_pairs_hook=_strict_object_pairs_226_0334);body=(HERE/'body.bin').read_bytes()
    require(json.loads(json.dumps(inspect(data,body,records['source'])))==records,'record drift')
    if args.rebuild:
        require(subprocess.check_output(['rustc','+1.95.0','-V'],text=True).strip()=='rustc 1.95.0 (59807616e 2026-04-14)','compiler')
        with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
            subprocess.run(['cargo','+1.95.0','build','--release','--offline','--locked','--manifest-path',str(HERE/'harness/Cargo.toml')],check=True,env=dict(os.environ,CARGO_TARGET_DIR=tmp,RUSTFLAGS='-C save-temps'))
            fresh,meta=extract(Path(tmp)/'release')
            require(fresh==body and meta==records['source'],'rebuild drift')
    print('node115',SHA,'312 bytes; 233 raw equal; 43 non-relocation differences; UNMATCHED')
if __name__=='__main__':main()
