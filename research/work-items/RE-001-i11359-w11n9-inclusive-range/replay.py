#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Static full-function comparison and execution of independently compiled tests only."""
import hashlib, io, json, subprocess, sys, tempfile
from pathlib import Path
import capstone, elftools
from elftools.elf.elffile import ELFFile
P = Path(__file__).resolve().parent
ROOT = P.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import fde_extents
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x57f2c40, 0x57f2d24

def check(ok, message):
    if not ok: raise ValueError(message)

def digest(b): return hashlib.sha256(b).hexdigest()

def reject(fn):
    try: fn()
    except ValueError: return
    raise ValueError('negative control accepted')

def build(directory, source=P):
    subprocess.run(['cargo', '+1.95.0', 'rustc', '--offline', '--locked', '--release',
                    '--lib', '--manifest-path', str(source/'Cargo.toml'), '--target-dir', str(directory),
                    '--', '-Csave-temps', '-Crelocation-model=pie'], check=True)
    objects = [ELFFile(io.BytesIO(p.read_bytes())) for p in directory.glob('release/deps/inclusive_range-*.inclusive_range*.rcgu.o')]
    wrapper, = (o for o in objects if o.get_section_by_name('.text.inclusive_end'))
    rel = wrapper.get_section_by_name('.rela.text.inclusive_end')
    r, = rel.iter_relocations()
    check((r['r_info_type'], r['r_offset'], r['r_addend']) == (4, 1, -4), 'wrapper relocation')
    name = wrapper.get_section(rel['sh_link']).get_symbol(r['r_info_sym']).name
    check('vec_deque' in name and 'partition_point' in name, 'symbol identity')
    obj, = (o for o in objects if o.get_section_by_name('.text.'+name))
    symbol, = obj.get_section_by_name('.symtab').get_symbol_by_name(name)
    section = obj.get_section(symbol['st_shndx'])
    check(symbol['st_value'] == 0 and symbol['st_size'] == section['sh_size'] and symbol['st_info']['type'] == 'STT_FUNC', 'complete source extent')
    check(not any(s['sh_type'] in ('SHT_REL','SHT_RELA') and s['sh_info'] == symbol['st_shndx'] for s in obj.iter_sections()), 'source relocations')
    return section.data(), name

def main():
    node = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    check(digest(node) == SHA, 'target identity')
    print('target', SHA, flush=True)
    print('Python', sys.version.split()[0], 'capstone', capstone.__version__, 'pyelftools', elftools.__version__, flush=True)
    print(subprocess.check_output(['rustc', '+1.95.0', '-Vv'], text=True), flush=True)
    fdes = {x['start']: x['end'] for x in fde_extents.eh_frame_records(node)[1]}
    check(fdes.get(START) == END, 'FDE extent')
    text = ELFFile(io.BytesIO(node)).get_section_by_name('.text')
    def body(start):
        end = fdes[start]
        check(text['sh_addr'] <= start < end <= text['sh_addr']+text['sh_size'], 'text extent')
        off = text['sh_offset']+start-text['sh_addr']
        return node[off:off+end-start]
    for line in (P/'instructions.tsv').read_text(encoding="utf-8").splitlines()[1:]:
        va, raw, instruction = line.split('\t')
        va = int(va, 16); raw = bytes.fromhex(raw)
        off = text['sh_offset'] + va - text['sh_addr']
        check(node[off:off+len(raw)] == raw, 'saved instruction bytes')
        decoded = list(capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm(raw, va))
        check(len(decoded) == 1 and (decoded[0].mnemonic+' '+decoded[0].op_str).rstrip() == instruction, 'saved instruction decode')
    target = body(START)
    check(digest(target) == '0a2e00e8e9db480385469dfb74928d8aef9ff2b16284f7fb5e7e0e657bd0d121', 'body hash')
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    def edge(start, site, destination):
        instructions = {a:(size, op, args) for a,size,op,args in cs.disasm_lite(body(start), start)}
        check(instructions.get(site) == (5, 'call', hex(destination)), 'caller edge')
    edge(0x4dce320, 0x4dce3e3, START)
    edge(0x5a5dbc0, 0x5a5e1a7, 0x4dce320)
    reject(lambda: edge(0x4dce320, 0x4dce3e3, 0x57f2fb0))
    instructions = list(cs.disasm(target, START))
    check(sum(i.size for i in instructions) == len(target), 'complete decoding')
    check(not any(i.mnemonic == 'call' for i in instructions), 'unexpected helper')
    for i in instructions:
        if i.mnemonic.startswith('j'):
            check(START <= int(i.op_str,16) < END, 'external branch')
    def compare(raw, expected=target):
        check(len(raw) == len(expected) == END-START, 'extent mismatch')
        check(raw == expected, 'raw mismatch')
    with tempfile.TemporaryDirectory(dir=P) as temp:
        t = Path(temp)
        a, name = build(t/'a')
        b, name2 = build(t/'b')
        check((a,name) == (b,name2), 'repeat mismatch')
        compare(a)
        for offset in range(len(target)):
            mutated = bytearray(target); mutated[offset] ^= 1
            reject(lambda: compare(a, bytes(mutated)))
        reject(lambda: compare(a[:-1]))
        reject(lambda: compare(a+b'\x00'))
        subprocess.run(['cargo', '+1.95.0', 'test', '--locked', '--offline', '--manifest-path', str(P/'Cargo.toml'), '--target-dir', str(t/'tests'), '--', '--nocapture'], check=True)
        mutant = t/'mutant'; mutant.mkdir()
        for n in ['Cargo.toml', 'Cargo.lock']: (mutant/n).write_bytes((P/n).read_bytes())
        (mutant/'range.rs').write_text((P/'range.rs').read_text(encoding="utf-8").replace('row.key <= *endpoint', 'row.key < *endpoint'), encoding="utf-8")
        wrong, _ = build(t/'mutant-build', mutant)
        reject(lambda: compare(wrong))
        result = subprocess.run(['cargo', '+1.95.0', 'test', '--locked', '--offline', '--manifest-path', str(mutant/'Cargo.toml'), '--target-dir', str(t/'mutant-tests')], capture_output=True, text=True)
        check(result.returncode != 0 and 'test result: FAILED' in result.stdout, 'semantic mutant survived')
        print('strict mutant tests (expected failure):\n'+result.stdout, flush=True)
    print(json.dumps(dict(start=hex(START), end=hex(END), body_sha256=digest(target), source_symbol=name,
        comparison='two fresh builds raw-equal, whole FDE and STT_FUNC', masks=[], relocations=[],
        controls='all single-byte flips, truncation, extension, wrong caller, compiled strict mutant rejected'), indent=2), flush=True)
if __name__ == '__main__': main()
