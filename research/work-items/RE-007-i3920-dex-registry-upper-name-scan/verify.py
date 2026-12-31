#!/usr/bin/env python3
"""Unlinked Rust reconstruction of the upper registry closure's name iterator."""
import importlib.util, io, json, os, struct, subprocess, sys, tempfile
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location('limits', HERE.parent / 'RE-007-node115-dex-registry-limits/verify.py')
lib = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lib)
A, E, GOT = 0x3d2a6b0, 0x3d2a72a, 0x64df9f8
CALLER, CALL = 0x3c48b40, 0x3c48f04
require = lib.require

def _strict_object_pairs_224_0234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def build():
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        command = ['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked']
        print('RUSTFLAGS=-Csave-temps', ' '.join(command), flush=True)
        subprocess.run(command, cwd=HERE/'probe', env=dict(os.environ, CARGO_TARGET_DIR=tmp, RUSTFLAGS='-Csave-temps'), check=True)
        found = []
        for path in (Path(tmp)/'release/deps').glob('*.rcgu.o'):
            obj = ELFFile(io.BytesIO(path.read_bytes()))
            for symbol in obj.get_section_by_name('.symtab').iter_symbols():
                if symbol.name != 'registry_name_any': continue
                section = obj.get_section(symbol['st_shndx'])
                body = section.data()
                require(symbol['st_value'] == 0 and symbol['st_size'] == len(body) == E-A, 'complete source extent')
                rel, = lib.relocations(obj, section)
                require(rel[:4] == (35, 9, -4, 'bcmp') and body[35:39] == bytes(4), 'unplaced bcmp RELA')
                found.append(body)
        require(len(found) == 1, 'unique source definition')
        return found[0]

def check(body, source):
    require(lib.destination(body, A, 35) == GOT, 'exact bcmp GOT')
    require(body[:35]+body[39:] == source[:35]+source[39:], 'instructions outside RELA')

def main():
    print(HERE.name, subprocess.check_output(['rustc','+1.95.0','--version'],text=True).strip(), 'capstone', capstone.__version__)
    binary = lib.BINARY_PATH.read_bytes()
    require(lib.digest(binary) == lib.EXPECTED_BINARY_SHA256, 'node115 digest')
    print('target', lib.digest(binary))
    node = ELFFile(io.BytesIO(binary))
    fdes = lib.load_fde_map()
    require(fdes[A] == E and fdes[CALLER] == 0x3c49212, 'actual FDE boundaries')
    target = lib.read(node, A, E-A, '.text')
    source = build()
    require(source == build(), 'two clean builds')
    check(target, source)
    lib.read(node, GOT, 8, '.got')
    dyn = node.get_section_by_name('.rela.dyn')
    syms = node.get_section(dyn['sh_link'])
    rel, = [r for r in dyn.iter_relocations() if r['r_offset'] == GOT]
    require(rel['r_info_type'] == 6 and rel['r_addend'] == 0 and syms.get_symbol(rel['r_info_sym']).name == 'bcmp', 'GLOB_DAT bcmp import')
    caller = lib.read(node, CALLER, fdes[CALLER]-CALLER, '.text')
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    ins, = [i for i in md.disasm(caller,CALLER) if i.address == CALL]
    require(ins.mnemonic == 'call' and ins.bytes[0] == 0xe8 and lib.destination(bytes(ins.bytes),CALL,1) == A, 'pinned deploy-check call')
    fields = [dict(offset=35, width=4, kind=9, addend=-4, symbol='bcmp', destination=hex(GOT))]
    comparison = lib.bp.compare(source, target, fields)
    require(comparison['relocation_qualified'], comparison)
    for i in range(len(target)):
        bad = bytearray(target); bad[i] ^= 1
        try: check(bad,source)
        except ValueError: pass
        else: raise ValueError(f'accepted corruption {i}')
    bad = bytearray(target)
    struct.pack_into('<i',bad,35,GOT+8-(A+39))
    require(lib.bp.compare(source,bad,fields)['relocation_qualified'], 'masked twin control setup')
    try: check(bad,source)
    except ValueError: pass
    else: raise ValueError('accepted masked twin')
    registry = lib.bp.load_registry(ROOT)
    overlaps = [w for w in registry['windows'] if w['target']=='node115' and w['start']<E and w['end']>A]
    prepare = '--prepare' in sys.argv
    require(not overlaps if prepare else len(overlaps)==1 and overlaps[0]['id']=='node115-dex-upper-name-any-3d2a6b0' and overlaps[0].get('dependency')=='rust-core', 'overlap and dependency audit')
    record = dict(target_sha256=lib.digest(binary), start=A,end=E,caller=CALLER,call=CALL,caller_sha256=lib.digest(caller),source_sha256=lib.digest(source), target_body_sha256=lib.digest(target),relocations=fields,comparison=comparison,negative_controls=123)
    if prepare:
        (HERE/'body.bin').write_bytes(source)
        (HERE/'records.json').write_text(json.dumps(record,indent=2)+'\n')
    else:
        require(json.loads((HERE/'records.json').read_text(), object_pairs_hook=_strict_object_pairs_224_0234) == record, 'records replay')
        require((HERE/'body.bin').read_bytes() == source, 'unlinked body replay')
    print('PASS two builds; caller',hex(CALL),'->',hex(A),'-> GOT',hex(GOT),'bcmp; 123 corruption controls; overlaps',len(overlaps))
    print(json.dumps(comparison,sort_keys=True))
if __name__ == '__main__': main()
