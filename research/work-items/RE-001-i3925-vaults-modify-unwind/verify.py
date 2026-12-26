"""RE-001 #3925. Read node #115 exception tables and interpret Vault::modify cleanup."""
import hashlib
import io
import itertools
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("Assertions required")
ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as unwind
import x86_115 as x

rig = runpy.run_path(str(ROOT / 'research/work-items/RE-001-node115-vaults-behavior-gates/verify.py'))
START, END = 0x44ad030, 0x44ad9d4
EARLY = (0x44ad198, 0x44ad1e4, 0x44ad946)
ASSIGN = 0x44ad217
LATE = (0x44ad598, 0x44ad5a9, 0x44ad6b8, 0x44ad748, 0x44ad759, 0x44ad876)
PADS = {**dict.fromkeys(EARLY + LATE, 0x44ad986), ASSIGN: 0x44ad959,
        0x44ad6b8: 0x44ad984, 0x44ad876: 0x44ad982}
EXCEPTION = 0x123456789abc
VAULT = rig['VM_VAULT']


def inspect(target):
    frame = target.frame(START)
    assert frame['range'] == END - START and frame['lsda_va'] == 0x33ba38
    assert frame['personality'] == 'rust_eh_personality' and not frame['types']
    assert len(frame['sites']) == 8
    print('FDE', hex(frame['fde']), 'LSDA', hex(frame['lsda_va']), frame['lsda'].hex())
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    code = list(cs.disasm(target.body(START, END - START), START))
    assert code[-1].address + code[-1].size == END
    calls = {i.address: i for i in code if i.mnemonic == 'call'}
    pads = {}
    for off, size, landing, action in frame['sites']:
        assert not action
        for pc, op in calls.items():
            if START + off <= pc + op.size - 1 < START + off + size and landing:
                assert pc not in pads
                pads[pc] = START + landing
                print(hex(pc), op.bytes.hex(), op.op_str, '->', hex(pads[pc]))
    assert pads == PADS
    assert calls[0x44ad9cf].op_str == '0x63f0a50'
    elf = ELFFile(io.BytesIO(target.data))
    plt = elf.get_section_by_name('.plt')
    off = 0x63f0a50 - plt['sh_addr']
    assert plt.data()[off:off+6] == bytes.fromhex('ff2522d70f00')
    rela = elf.get_section_by_name('.rela.plt')
    entry, = [r for r in rela.iter_relocations() if r['r_offset'] == 0x64ee178]
    assert entry['r_info_type'] == 7 and entry['r_addend'] == 0
    assert elf.get_section(rela['sh_link']).get_symbol(entry['r_info_sym']).name == '_Unwind_Resume'
    return pads, {op.address for op in code if op.address >= 0x44ad959}


class Resumed(Exception):
    pass


class Fault(rig['ModifyRig']):
    def step(self, op):
        if self.site == ASSIGN and op.va == 0x44ad20d:
            # Synthetic only. Normally the earlier guard requires tag zero.
            for off, value in [(0, 2), (8, 123), (24, 7)]:
                self.memory.write(VAULT + off, 8, value)
        if op.va == self.site:
            self.cleaning = True
            self.regs[x.RAX] = EXCEPTION
            self.regs[x.RDX] = 0
            return self.pad
        if op.va == 0x44ad9cf:
            assert self.cleaning and self.regs[x.RDI] == EXCEPTION
            raise Resumed
        return super().step(op)

    def on_dealloc(self, m):
        if not self.cleaning:
            return super().on_dealloc(m)
        assert m.regs[x.RDX] == 0
        ptr, cap = m.regs[x.RDI], m.regs[x.RSI]
        self.drops.append({(rig['VM_NEW_NAME_PTR'], 32): 'N',
                           (rig['VM_NEW_DESC_PTR'], 64): 'D'}.get((ptr, cap), '!'))

    def observe(self, site, pad, ncap, dcap):
        self.site, self.pad, self.cleaning, self.drops = site, pad, False, []
        late = site in LATE
        case = rig['vm_base_case'](
            convert=not late, rel_in=int(late), once_flag=1, act_b7=1,
            perp_mode='tree', spot_mode='tree',
            act_name_len=5 if ncap else ncap, act_name_cap=ncap,
            act_desc_len=15 if dcap else dcap, act_desc_cap=dcap)
        try:
            self.eval_case(case)
        except Resumed:
            if site == ASSIGN:
                assert [self.memory.read(VAULT + i, 8) for i in (0, 8, 24)] == [2, 0, 0]
            if late:
                for off, cap, key in [(0x28, ncap, 'VM_NEW_NAME_PTR'), (0x40, dcap, 'VM_NEW_DESC_PTR')]:
                    if cap:
                        assert self.memory.read(VAULT + off, 8) == rig[key]
            parent = self.memory.read(VAULT, 8) == 2
            return str(int(parent)) + ':' + ''.join(self.drops)
        raise AssertionError(f'call {site:#x} not reached')


def build():
    with tempfile.TemporaryDirectory() as tmp:
        cmd = ['cargo', '+1.95.0', 'build', '--offline', '--locked', '--release']
        print('clean build', *cmd)
        subprocess.run(cmd, check=True, cwd=HERE, env=dict(os.environ, CARGO_HOME=tmp + '/home',
                       CARGO_TARGET_DIR=tmp))
        probe = Path(tmp) / 'release/cleanup'
        return hashlib.sha256(probe.read_bytes()).hexdigest(), subprocess.check_output([probe], text=True)


EXPECTED_PROBE_EXACT = ['//! Ownership projection only. Observe actual Rust unwind order on synthetic values.', 'use std::cell::RefCell;', 'use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};', '', '#[derive(Default)]', "struct State<'a> {", '    relationship: Relationship,', "    name: Option<Text<'a>>,", "    description: Option<Text<'a>>,", '}', '', '#[derive(Default)]', 'enum Relationship {', '    #[default]', '    Initial,', '    Failing(FailDrop),', '    Parent,', '}', '', 'struct FailDrop;', 'impl Drop for FailDrop {', '    fn drop(&mut self) {', '        resume_unwind(Box::new(73u8));', '    }', '}', '', "struct Text<'a>(String, char, &'a RefCell<String>);", "impl Drop for Text<'_> {", '    fn drop(&mut self) {', '        if self.0.capacity() != 0 {', '            self.2.borrow_mut().push(self.1);', '        }', '    }', '}', '', '#[derive(Clone, Copy, PartialEq)]', 'enum Stage {', '    Before,', '    Assign,', '    After,', '}', '', 'fn observe(stage: Stage, name_cap: Option<usize>, desc_cap: Option<usize>) -> String {', '    let events = RefCell::new(String::new());', '    let mut vault = State::default();', '    if stage == Stage::Assign {', '        vault.relationship = Relationship::Failing(FailDrop);', '    }', '    let failure = catch_unwind(AssertUnwindSafe(|| {', "        let name = name_cap.map(|n| Text(String::with_capacity(n), 'N', &events));", "        let description = desc_cap.map(|n| Text(String::with_capacity(n), 'D', &events));", '        if stage == Stage::Assign {', '            vault.relationship = Relationship::Parent;', '        }', '        if stage == Stage::After {', '            vault.name = name;', '            vault.description = description;', '        }', '        resume_unwind(Box::new(73u8))', '    }));', '    assert_eq!(failure.unwrap_err().downcast_ref::<u8>(), Some(&73));', '    let parent = matches!(vault.relationship, Relationship::Parent);', '    let drops = events.borrow().clone();', '    format!("{}:{}", u8::from(parent), drops)', '}', '', 'fn main() {', '    for stage in [Stage::Before, Stage::Assign, Stage::After] {', '        for name in [None, Some(0), Some(32)] {', '            for desc in [None, Some(0), Some(64)] {', '                println!("{}", observe(stage, name, desc));', '            }', '        }', '    }', '}', '', '#[test]', 'fn unwind_preserves_assigned_values() {', '    assert_eq!(observe(Stage::Before, Some(32), Some(64)), "0:DN");', '    assert_eq!(observe(Stage::Assign, Some(32), Some(64)), "1:DN");', '    assert_eq!(observe(Stage::After, Some(32), Some(64)), "0:");', '}']

def probe_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_PROBE_EXACT else 'probe.rs'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if probe_exact_mismatch(open(_exact_dir / 'probe.rs').read().splitlines()):
        raise AssertionError('probe.rs exact mismatch')
    target = unwind.load_target()
    assert unwind.SHA256 == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
    print('RE-001-i3925-vaults-modify-unwind', unwind.SHA256, 'capstone', capstone.__version__)
    pads, tail = inspect(target)
    image = x.Image(target.data)
    assert image.exact_fde(START) == (START, END)
    assert image.relative()[0x64df4a0] == 0x635de30
    assert image.exact_fde(0x635de30) == (0x635de30, 0x635ded5)
    vm = Fault(image)
    vm.site, vm.cleaning = None, False
    vm.eval_case(rig['vm_base_case'](convert=True, act_name_len=5, act_desc_len=15))
    assert ASSIGN not in vm.seen and vm.drop_rel_calls == 0
    print('normal conversion skips 0x44ad217')
    vm.seen.clear()
    digest, raw = build()
    assert (digest, raw) == build()
    print('two equal probes', digest)
    cases = []
    for site, pad in sorted(pads.items()):
        stage = 0 if site in EARLY else 1 if site == ASSIGN else 2
        for i, (n, d) in enumerate(itertools.product((None, 0, 32), (None, 0, 64))):
            if stage == 2 and (n == 0 or d == 0):
                continue  # length rejection precedes late calls
            got = vm.observe(site, pad, n, d)
            want = raw.splitlines()[stage * 9 + i]
            assert got == want, (site, n, d, got, want)
            print(hex(site), n, d, got)
            cases.append(((site, pad, n, d), want))
    assert vm.seen >= tail and len(tail) == 31 and len(cases) == 60
    assert sum(args[0] == ASSIGN for args, _ in cases) == 9
    print(len(cases), 'outcomes matched,', len(tail), 'cleanup instructions including forced assignment')
    for address in (0x44ad998, 0x44ad9b8):
        assert target.body(address, 1) == b'\x74'
        mutant = Fault(image, {address: 0x75})
        diffs = sum(mutant.observe(*args) != expect for args, expect in cases)
        print('reversed branch', hex(address), 'changed', diffs)
        assert diffs == len(cases)


if __name__ == '__main__':
    main()
