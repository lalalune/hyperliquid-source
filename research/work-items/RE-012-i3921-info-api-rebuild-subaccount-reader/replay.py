#!/usr/bin/env python3
"""Static target checks and execution of independently authored Rust only. MIT."""
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PRIOR = ROOT / 'research/work-items/RE-012-i3921-info-api-ownership-subaccount-rows'
SOURCE = ROOT / 'src/info-api/src/subaccounts.rs'
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import eh_frame_records

# Newly checked constructor argument and cleanup anchors; addresses are ELF VAs.
ANCHORS = {
    0x2cfa68e: ('lea', 'rbp, [r12 + 0x18]'),
    0x2cfa693: ('mov', 'qword ptr [rsp + 8], r13'),
    0x2cfa698: ('mov', 'dword ptr [rsp], 0'),
    0x2cfa6c5: ('xor', 'r8d, r8d'),
    0x2cfa6e7: ('mov', 'rdx, r13'),
    0x2313697: ('call', '0x2329000'),
    0x23136a8: ('imul', 'rsi, rax, 0x158'),
    0x2329012: ('mov', 'rcx, qword ptr [rdi + 0x10]'),
    0x232905c: ('sub', 'r12, rbp'),
    0x232905f: ('je', '0x2329107'),
    0x232906a: ('imul', 'rax, rbp, 0x158'),
    0x232907a: ('mov', 'rsi, qword ptr [rcx + rax + 0xa8]'),
    0x2329087: ('mov', 'rdi, qword ptr [r14 + 0xb0]'),
    0x232909f: ('mov', 'r15, qword ptr [r14 + 0xd0]'),
    0x23290c0: ('add', 'rbx, 0x90'),
    0x2329052: ('call', '0x2314660'),
    0x2e021b0: ('mov', 'r15, qword ptr [rdi + 0x10]'),
    0x2e021d0: ('add', 'r12, 0x90'),
}
EXTRA = {0x2313690: 0x23136ec, 0x2329000: 0x2329147, 0x2e021a0: 0x2e0221f}

def sha(data):
    return hashlib.sha256(data).hexdigest()

def static():
    spec = importlib.util.spec_from_file_location('prior_subaccounts', PRIOR / 'replay.py')
    prior = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(prior)
    bodies, record, raw = prior.extract()
    assert record == json.loads((PRIOR / 'observations.json').read_text(encoding="utf-8"))
    prior.controls(bodies, record)
    data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    elf = ELFFile(io.BytesIO(data))
    fdes = {r['start']: r for r in eh_frame_records(data)[1]}
    for start, end in EXTRA.items():
        assert fdes[start]['end'] == end
        sec = next(s for s in elf.iter_sections() if s['sh_addr'] <= start < s['sh_addr'] + s['sh_size'])
        offset = sec['sh_offset'] + start - sec['sh_addr']
        bodies[start] = data[offset:offset + end-start]
    ins = prior.decode(bodies)
    for address, expected in ANCHORS.items():
        assert (ins[address].mnemonic, ins[address].op_str) == expected, hex(address)
    for start, end in EXTRA.items():
        rows = list(prior.MD.disasm(bodies[start], start))
        assert sum(i.size for i in rows) == end-start
        for i in rows:
            if i.mnemonic.startswith('j') and i.operands[0].type == capstone.x86.X86_OP_IMM:
                assert i.operands[0].imm in ins
    # Both constructor and prefix-drop load the same deallocation slot.
    rels = {r['r_offset']: r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()}
    for address in [0x23136b8, 0x2329029, 0x2e021bd]:
        i = ins[address]
        mem = next(op.mem for op in i.operands if op.type == capstone.x86.X86_OP_MEM)
        slot = i.address + i.size + mem.disp
        assert slot == 0x64df4a0 and rels[slot]['r_addend'] == 0x635de30
    # Compact new observations, retaining actual instruction bytes.
    lines = ['Target SHA-256 ' + sha(data)]
    for start, end in {**prior.RANGES, **EXTRA}.items():
        lines.append(f'FDE {start:#x}..{end:#x} sha256={sha(bodies[start])} fde={fdes[start]["fde"]:#x} lsda={fdes[start]["lsda"]}')
    for address in sorted(ANCHORS):
        i = ins[address]
        lines.append(f'{address:#x} {bytes(i.bytes).hex():24s} {i.mnemonic} {i.op_str}'.rstrip())
    observed = '\n'.join(lines) + '\n'
    assert observed == (HERE / 'observations.txt').read_text(encoding="utf-8")
    # Wrong bound, context mode, account selection, and cleanup stride rejected
    # by semantic assertions, without relying on a body hash.
    for address in [0x2cfa698, 0x2cfa6c5, 0x232906a, 0x23290c0]:
        i = ins[address]
        modified = bytearray(i.bytes)
        modified[-1] ^= 1
        decoded = list(prior.MD.disasm(modified, address))
        assert not decoded or (decoded[0].mnemonic, decoded[0].op_str) != ANCHORS[address]
    print('PASS 7 FDEs; prior 59 anchors and 9 controls; 18 added anchors and 4 controls')
    print('PASS prefix cleanup length/stride, constructor arguments and shared deallocation relocation')

def command(args, log):
    result = subprocess.run(args, cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    log.write_text(result.stdout, encoding="utf-8")
    if result.returncode:
        print(result.stdout)
        raise AssertionError(f'failed ({result.returncode}): {args}')
    return result.stdout

def builds(work):
    print(command(['rustc', '--version', '--verbose'], work / 'rustc.txt').strip())
    src = SOURCE.read_text(encoding="utf-8")
    driver = (HERE / 'driver.rs').read_text(encoding="utf-8")
    flags = ['--edition=2021', '--test', '-C', 'opt-level=2', '-C', 'overflow-checks=yes', '-C', 'debuginfo=0']
    paths = []
    for index in range(2):
        exe = work / f'baseline{index}'
        command(['rustc', *flags, str(HERE / 'driver.rs'), '-o', str(exe)], work / f'build{index}.txt')
        out = command([str(exe)], work / f'test{index}.txt')
        assert '5 passed; 0 failed' in out
        paths.append(exe)
    assert paths[0].read_bytes() == paths[1].read_bytes()
    print('PASS two fresh optimized Rust builds, identical test executable SHA-256', sha(paths[0].read_bytes()))
    print('PASS 5 target-grounded contract tests in each build (not target execution)')
    mutants = [
        ('off-by-one', '.len() > 100', '.len() >= 100'),
        ('characters-not-bytes', 'context_name.len()', 'context_name.chars().count()'),
        ('wrong-row-address', '&source.sub_account_user', '&source.master'),
        ('spot-mode', '&source.sub_account_user, true', '&source.sub_account_user, false'),
        ('drop-last-row', 'for row in rows {', 'for row in rows.iter().take(rows.len().saturating_sub(1)) {'),
        ('master-copy', 'master: source.master', 'master: source.sub_account_user'),
        ('reverse-order', 'for row in rows {', 'for row in rows.iter().rev() {'),
    ]
    for label, before, after in mutants:
        assert before in src
        mutant = work / f'{label}.rs'
        mutant.write_text(src.replace(before, after), encoding="utf-8")
        harness = work / 'mutant_driver.rs'
        harness.write_text(driver.replace('../../../src/info-api/src/subaccounts.rs', str(mutant)), encoding="utf-8")
        exe = work / 'mutant'
        command(['rustc', *flags, str(harness), '-o', str(exe)], work / f'{label}-build.txt')
        result = subprocess.run([str(exe)], cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        (work / f'{label}-test.txt').write_text(result.stdout, encoding="utf-8")
        assert result.returncode != 0 and 'test result: FAILED' in result.stdout, label
        print('REJECT compiled source mutation', label)
    env = dict(os.environ, CARGO_BUILD_JOBS='2')
    args = ['cargo', 'test', '--offline', '--locked', '--manifest-path', 'src/info-api/Cargo.toml', '--target-dir', str(work / 'cargo'), '-j2']
    result = subprocess.run(args, cwd=ROOT, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    (work / 'cargo.txt').write_text(result.stdout, encoding="utf-8")
    assert result.returncode == 0, result.stdout
    for line in result.stdout.splitlines():
        if line.startswith('test result:'): print('cargo', line)

if __name__ == '__main__':
    os.chdir(ROOT)
    for name, digest in json.loads((HERE / "inputs.json").read_text(encoding="utf-8")).items():
        assert sha((ROOT / name).read_bytes()) == digest, name
    static()
    base = ROOT / 'work/worker42-round7'
    base.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix='replay-', dir=base))
    builds(work)
    print('PASS offline replay; logs:', work.relative_to(ROOT))
