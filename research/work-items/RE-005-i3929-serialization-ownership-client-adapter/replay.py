#!/usr/bin/env python3
"""MIT. Build independent Rust and compare statically. Never execute target code."""
import argparse
import hashlib
import io
import json
import pathlib
import subprocess
import sys
import tempfile
import capstone
from elftools.elf.elffile import ELFFile

P = pathlib.Path(__file__).resolve().parent
ROOT = P.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import eh_frame_records
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END, CALLEE = 0x5ab7f10, 0x5ab7f5a, 0x4fbad90
FLAGS = ['--edition=2021', '--crate-type=lib', '--emit=obj', '-C', 'opt-level=3',
         '-C', 'panic=abort', '-C', 'relocation-model=static']
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True

def run(args):
    return subprocess.check_output([str(a) for a in args], cwd=ROOT, stderr=subprocess.STDOUT).decode()

def sha(data):
    return hashlib.sha256(data).hexdigest()

def exact(candidate, target):
    assert len(candidate) == len(target) == 74, 'complete extent'
    assert candidate == target, 'raw bytes differ (no masks)'

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    compiler = run(['rustc', '--version', '--verbose'])
    assert 'release: 1.95.0\n' in compiler and 'host: x86_64-unknown-linux-gnu\n' in compiler
    binary = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    assert sha(binary) == DIGEST
    elf = ELFFile(io.BytesIO(binary))
    def offset(a, n):
        for section in elf.iter_sections():
            if section['sh_type'] != 'SHT_NOBITS' and section['sh_addr'] <= a < a+n <= section['sh_addr']+section['sh_size']:
                return section['sh_offset'] + a-section['sh_addr']
        raise AssertionError('outside file-backed sections')
    def raw(a, n):
        off = offset(a, n)
        return binary[off:off+n]
    _, fdes = eh_frame_records(binary)
    fdes = {f['start']: f for f in fdes}
    fde = fdes[START]
    assert fde['end'] == END and fde['lsda'] is None
    body = raw(START, END-START)
    instructions = list(MD.disasm(body, START))
    assert sum(i.size for i in instructions) == 74
    calls = [i for i in instructions if i.group(capstone.CS_GRP_CALL)]
    assert len(calls) == 1 and calls[0].address == START+11
    assert calls[0].operands[0].imm == CALLEE
    assert fdes[CALLEE]['end'] == 0x4fbb008
    # Caller identity is rechecked at real instruction boundaries, not E8 scans.
    caller = fdes[0x5aac7c0]
    ci = list(MD.disasm(raw(caller['start'], caller['end']-caller['start']), caller['start']))
    assert sum(i.size for i in ci) == caller['end']-caller['start']
    cc = {i.address:i for i in ci}
    load = cc[0x5aac96c]
    assert load.mnemonic == 'lea' and load.reg_name(load.operands[0].reg) == 'rdx'
    assert load.reg_name(load.operands[1].mem.base) == 'rip'
    assert load.address+load.size+load.operands[1].mem.disp == START
    assert cc[0x5aac973].op_str == 'rdi, rsp' and cc[0x5aac976].op_str == 'rsi, r14'
    assert cc[0x5aac979].mnemonic == 'call' and cc[0x5aac979].operands[0].imm == 0x5824f20
    code = {i.address:i for i in instructions}
    edges = []
    for i in instructions:
        following = i.address+i.size
        if i.group(capstone.CS_GRP_JUMP):
            dest = i.operands[0].imm
            assert dest in code
            edges.append([hex(i.address), hex(dest)])
            if i.mnemonic != 'jmp': edges.append([hex(i.address), hex(following)])
        elif not i.group(capstone.CS_GRP_RET):
            assert following in code
            edges.append([hex(i.address), hex(following)])
    (ROOT/'work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='worker3-client-adapter-', dir=ROOT/'work') as scratch:
        scratch = pathlib.Path(scratch)
        script = scratch/'placement.ld'
        script.write_text('SECTIONS { .text 0x5ab7f10 : SUBALIGN(1) { *(.text.client_adapter) }\n'
                          '/DISCARD/ : { *(.eh_frame) *(.comment) *(.note*) } }\n'
                          'decode_client = 0x4fbad90;\n', encoding="utf-8")
        bodies, objects = [], []
        for build in range(2):
            obj = scratch/f'build{build}.o'
            linked = scratch/f'build{build}.elf'
            source = P/'adapter.rs'
            if build == 1:
                relocated = scratch/'relocated-source'
                relocated.mkdir()
                source = relocated/'adapter.rs'
                source.write_bytes((P/'adapter.rs').read_bytes())
            run(['rustc', *FLAGS, source, '-o', obj])
            objects.append(obj.read_bytes())
            oe = ELFFile(io.BytesIO(objects[-1]))
            section = oe.get_section_by_name('.text.client_adapter')
            assert section['sh_size'] == 74
            reloc = oe.get_section_by_name('.rela.text.client_adapter')
            rs = list(reloc.iter_relocations())
            assert len(rs) == 1
            r = rs[0]
            symbol = oe.get_section(reloc['sh_link']).get_symbol(r['r_info_sym']).name
            assert (r['r_offset'], r['r_info_type'], r['r_addend'], symbol) == (12,4,-4,'decode_client')
            run(['ld', '-T', script, '-o', linked, obj])
            le = ELFFile(io.BytesIO(linked.read_bytes()))
            ls = le.get_section_by_name('.text')
            assert ls['sh_addr'] == START and ls['sh_size'] == 74
            symbols = le.get_section_by_name('.symtab')
            adapter = symbols.get_symbol_by_name('client_adapter')[0]
            helper = symbols.get_symbol_by_name('decode_client')[0]
            assert (adapter['st_value'], adapter['st_size']) == (START,74)
            assert helper['st_value'] == CALLEE and helper['st_shndx'] == 'SHN_ABS'
            bodies.append(ls.data())
            exact(bodies[-1], body)
        assert objects[0] == objects[1] and bodies[0] == bodies[1]
        exe = scratch/'behavior'
        run(['rustc','--edition=2021','--test','-C','opt-level=3',P/'behavior.rs',
             '-C',f'link-arg={scratch / "build0.o"}','-o',exe])
        behavior = run([exe,'--nocapture'])
        assert '16384 cases:' in behavior and '1 passed; 0 failed' in behavior
        # A changed semantic discriminator must fail independently compiled tests.
        mutant = scratch/'mutant.rs'
        mutant.write_text((P/'adapter.rs').read_text(encoding="utf-8").replace('if tag == 18 {','if tag == 17 {'), encoding="utf-8")
        mutant_obj = scratch/'mutant.o'
        run(['rustc',*FLAGS,mutant,'-o',mutant_obj])
        mutant_exe = scratch/'mutant-test'
        run(['rustc','--edition=2021','--test','-C','opt-level=3',P/'behavior.rs',
             '-C',f'link-arg={mutant_obj}','-o',mutant_exe])
        bad = subprocess.run([str(mutant_exe),'--nocapture'],cwd=ROOT,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
        assert bad.returncode != 0 and '0 passed; 1 failed' in bad.stdout
        controls = []
        for byte in range(74):
            corrupted = bytearray(bodies[0]);corrupted[byte] ^= 1
            try: exact(corrupted,body)
            except AssertionError: controls.append(f'byte_{byte}')
            else: raise AssertionError('accepted corrupted byte')
        for name, value in [('truncated',bodies[0][:-1]),('extended',bodies[0]+b'\0')]:
            try: exact(value,body)
            except AssertionError: controls.append(name)
            else: raise AssertionError('accepted bad extent')
        report = {'target_sha256':DIGEST,'source_sha256':sha((P/'adapter.rs').read_bytes()),
            'fde':fde,'file_offset':offset(START,74),'body_sha256':sha(body),
            'target_bytes':74,'candidate_bytes':74,'raw_equal_bytes':74,'masks':[],
            'independent_builds':2,'objects_equal':True,'object_sha256':sha(objects[0]),
            'relocation':{'offset':12,'type':'R_X86_64_PLT32','addend':-4,'symbol':'decode_client','resolved_va':hex(CALLEE)},
            'outbound_call':hex(calls[0].address),'callee_fde':fdes[CALLEE],
            'caller_fde':caller,'caller_body_sha256':sha(raw(caller['start'],caller['end']-caller['start'])),
            'selected_callback_load':hex(load.address),'vector_call':hex(0x5aac979),
            'instruction_count':len(instructions),'normal_cfg_edges':edges,
            'controls_rejected':controls+['changed_tag_Rust_behavior'],
            'rust_behavior_cases':16384,'rustc':compiler,'capstone':capstone.__version__,
            'ld':run(['ld','--version']).splitlines()[0],'rustc_flags':FLAGS,
            'limits':['decoder callee not reconstructed here','no original target execution',
                      'no whole-ELF identity','selected incoming binding is not a caller census']}
        selected = instructions + [cc[a] for a in (0x5aac96c,0x5aac973,0x5aac976,0x5aac979)]
        raw_lines = '\n'.join(f'{i.address:#x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}'.rstrip() for i in selected)+'\n'
        # Timing in Rust test output is intentionally excluded from reproducible snapshots.
        outputs = {'observations.json':json.dumps(report,indent=2,sort_keys=True)+'\n',
                   'instructions.tsv':raw_lines}
        for name,value in outputs.items():
            if args.write: (P/name).write_text(value, encoding="utf-8")
            else: assert (P/name).read_text(encoding="utf-8") == value, name
    print('PASS: 74/74 raw-equal bytes, no masks; two identical objects; 16384 Rust boundary cases; 77 rejected controls')

if __name__ == '__main__':
    main()
