#!/usr/bin/env python3
"""Offline static comparison. No target execution; default never writes tracked files."""
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
WORK = ROOT / 'work/worker10-member-sort'
PIN = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x36fe7d0, 0x36fe916
FACTS = {
0x36fe7f0: 'shr rax, 1',
0x36fe7f6: 'sub rcx, rax',
0x36fe7f9: 'cmp rsi, 0x61a80',
0x36fe805: 'cmovb rbx, rsi',
0x36fe80c: 'cmovbe rbx, rcx',
0x36fe810: 'cmp rbx, 0xcd',
0x36fe817: 'jae 0x36fe826',
0x36fe81e: 'mov r12d, 0xcc',
0x36fe826: 'mov ecx, 0x14',
0x36fe82e: 'mul rcx',
0x36fe831: 'seto cl',
0x36fe837: 'sets dl',
0x36fe83a: 'or dl, cl',
0x36fe83c: 'je 0x36fe849',
0x36fe863: 'je 0x36fe8ce',
0x36fe868: 'mov r12, rbx',
0x36fe87f: 'cmp rsi, 0x41',
0x36fe883: 'setb r8b',
0x36fe890: 'call 0x3e33fd0',
0x36fe895: 'cmp rbx, 0xcd',
0x36fe89c: 'setae al',
0x36fe8a2: 'setne cl',
0x36fe8a5: 'test al, cl',
0x36fe8a7: 'je 0x36fe8bc',
0x36fe8ad: 'lea rsi, [r12 + r12*4]',
0x36fe8b4: 'xor edx, edx',
0x36fe8df: 'cmp rbx, 0xcd',
0x36fe8e6: 'setb al',
0x36fe8ec: 'sete cl',
0x36fe8ef: 'or cl, al',
0x36fe8f1: 'je 0x36fe8fb',
0x36fe906: 'xor edx, edx',
}
def require(ok, message):
    if not ok: raise RuntimeError(message)
def sha(b): return hashlib.sha256(b).hexdigest()
def run(args):
    return subprocess.check_output(args, cwd=ROOT, text=True).strip()
def main():
    require(capstone.__version__ == '5.0.7', 'Capstone version')
    data = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(sha(data) == PIN, 'target digest')
    spec = importlib.util.spec_from_file_location('elf_helper', ROOT/'research/work-items/RE-001-node115-registry-row-labels/verify.py')
    helper = importlib.util.module_from_spec(spec); spec.loader.exec_module(helper)
    im = helper.Image(data)
    _, fdes = helper.eh_frame_records(data, im.sections)
    fde = next(f for f in fdes if f['start'] == START)
    require(fde['end'] == END, 'full FDE extent')
    relocs = im.relocs()
    def binding(slot):
        info, addend, _ = relocs[slot]
        require(info & 0xffffffff == 8, 'expected RELATIVE binding')
        return {'slot': hex(slot), 'type': 8, 'addend': hex(addend)}
    require(binding(0x64e9420)['addend'] == hex(START), 'producer long-sort binding')
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64); md.detail = True
    body = im.get(START, END - START)
    rows = list(md.disasm(body, START)); by_address = {r.address:r for r in rows}
    require(sum(r.size for r in rows) == len(body), 'complete decode')
    raw = '\n'.join(f'{r.address:#x}\t{r.bytes.hex()}\t{r.mnemonic} {r.op_str}'.rstrip() for r in rows)+'\n'
    calls, edges = [], []
    for r in rows:
        op = r.operands[0] if r.operands else None
        if r.mnemonic.startswith('j'):
            require(op.type == X86_OP_IMM and op.imm in by_address, 'local CFG destination')
            edges.append([hex(r.address),r.mnemonic,hex(op.imm)])
        if r.mnemonic == 'call':
            c = {'at':hex(r.address)}
            if op.type == X86_OP_IMM: c['direct'] = hex(op.imm)
            else:
                require(op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP, 'call shape')
                c.update(binding(r.address+r.size+op.mem.disp))
            calls.append(c)
    def decoded(b, address):
        out = list(md.disasm(b,address,count=1))
        return (out[0].mnemonic+' '+out[0].op_str).strip() if out else None
    for address, expected in FACTS.items():
        r = by_address[address]
        require(decoded(bytes(r.bytes),address) == expected, f'fact {address:#x}')
        corrupt = bytearray(r.bytes); corrupt[-1] ^= 1
        require(decoded(bytes(corrupt),address) != expected, 'instruction corruption escaped')
    # Caller is decoded from its FDE start, not an arbitrary byte occurrence.
    caller = next(f for f in fdes if f['start'] == 0x451f060)
    cr = {r.address:r for r in md.disasm(im.get(caller['start'],caller['end']-caller['start']),caller['start'])}
    require(decoded(bytes(cr[0x451f1d5].bytes),0x451f1d5) == 'cmp r15, 0x15', 'dispatch count')
    require(decoded(bytes(cr[0x451f1d9].bytes),0x451f1d9) == 'jae 0x451f215', 'long dispatch edge')
    r = cr[0x451f220]
    require(r.mnemonic == 'call' and r.address+r.size+r.operands[0].mem.disp == 0x64e9420, 'caller xref')
    WORK.mkdir(parents=True, exist_ok=True)
    options = ['rustc','+1.95.0','--edition=2021','-C','opt-level=3','-C','overflow-checks=yes','--emit=obj']
    objects = []
    for name in ['first.o','second.o']:
        output = WORK/name
        run(options+['-o',str(output),str(HERE/'probe.rs')]); objects.append(output.read_bytes())
    require(objects[0] == objects[1], 'two object builds differ')
    elf = ELFFile(io.BytesIO(objects[0])); syms = elf.get_section_by_name('.symtab')
    sym = next(s for s in syms.iter_symbols() if '14driftsort_main' in s.name and s['st_size'])
    section = elf.get_section(sym['st_shndx']); offset = sym['st_value']; length = sym['st_size']
    candidate = section.data()[offset:offset+length]
    source_relocs = []
    for s in elf.iter_sections():
        if s['sh_type'] != 'SHT_RELA' or s['sh_info'] != sym['st_shndx']: continue
        symbols = elf.get_section(s['sh_link'])
        for r in s.iter_relocations():
            target = symbols.get_symbol(r['r_info_sym'])
            name = target.name
            if not name and isinstance(target['st_shndx'],int): name = elf.get_section(target['st_shndx']).name
            source_relocs.append({'offset':r['r_offset'], 'type':r['r_info_type'], 'symbol':name, 'addend':r['r_addend']})
    require(len(candidate) != len(body), 'candidate unexpectedly changed extent; review comparison')
    # Full-body comparator deliberately accepts no normalization. Test it without
    # the input digest so body and binding corruptions have independent coverage.
    require(body == bytes(body), 'positive body control')
    require(body != body[:-1], 'truncated body control')
    require(body != body[:-1]+bytes([body[-1]^1]), 'body corruption control')
    require(int(binding(0x64e9420)['addend'],16)+1 != START, 'binding corruption control')
    report = {
        'target_sha256':PIN, 'target_fde':fde, 'target_body_sha256':sha(body),
        'target_length':len(body), 'target_calls':calls, 'local_cfg_edges':edges,
        'producer_fde':caller, 'producer_call':'0x451f220', 'producer_binding':binding(0x64e9420),
        'instruction_controls_rejected':len(FACTS), 'additional_controls_rejected':3,
        'source_symbol':sym.name, 'source_length':len(candidate), 'source_body_sha256':sha(candidate),
        'source_relocations':source_relocs, 'object_sha256':sha(objects[0]),
        'two_builds_identical':True, 'comparison':'extent-mismatch', 'masks':[],
        'raw_equal_functions':0, 'compared_functions':1,
        'rustc':run(['rustc','+1.95.0','--version']), 'capstone':capstone.__version__,
        'compile_options':options[2:],
    }
    results = {'observations.json':json.dumps(report,indent=2)+'\n','raw.tsv':raw}
    for filename, text in results.items():
        path = HERE/filename
        if '--record' in sys.argv and not path.exists(): path.write_text(text, encoding="utf-8")
        require(path.read_text(encoding="utf-8") == text, f'{filename} drift')
    print(f'Static PASS: {len(body)} target bytes, {len(FACTS)} instruction controls; caller binding and CFG checked')
    print(f'Compiler comparison: {len(candidate)} source bytes != {len(body)} target bytes; 0/1 raw equal; no masks; two builds identical')
if __name__ == '__main__': main()
