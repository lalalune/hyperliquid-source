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
    if not (frame['range'] == END - START and frame['lsda_va'] == 0x33ba38):
        raise AssertionError()
    if not (frame['personality'] == 'rust_eh_personality' and not frame['types']):
        raise AssertionError()
    if not (len(frame['sites']) == 8):
        raise AssertionError()
    print('FDE', hex(frame['fde']), 'LSDA', hex(frame['lsda_va']), frame['lsda'].hex())
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    code = list(cs.disasm(target.body(START, END - START), START))
    if not (code[-1].address + code[-1].size == END):
        raise AssertionError()
    calls = {i.address: i for i in code if i.mnemonic == 'call'}
    pads = {}
    for off, size, landing, action in frame['sites']:
        if not (not action):
            raise AssertionError()
        for pc, op in calls.items():
            if START + off <= pc + op.size - 1 < START + off + size and landing:
                if not (pc not in pads):
                    raise AssertionError()
                pads[pc] = START + landing
                print(hex(pc), op.bytes.hex(), op.op_str, '->', hex(pads[pc]))
    if not (pads == PADS):
        raise AssertionError()
    if not (calls[0x44ad9cf].op_str == '0x63f0a50'):
        raise AssertionError()
    elf = ELFFile(io.BytesIO(target.data))
    plt = elf.get_section_by_name('.plt')
    off = 0x63f0a50 - plt['sh_addr']
    if not (plt.data()[off:off+6] == bytes.fromhex('ff2522d70f00')):
        raise AssertionError()
    rela = elf.get_section_by_name('.rela.plt')
    entry, = [r for r in rela.iter_relocations() if r['r_offset'] == 0x64ee178]
    if not (entry['r_info_type'] == 7 and entry['r_addend'] == 0):
        raise AssertionError()
    if not (elf.get_section(rela['sh_link']).get_symbol(entry['r_info_sym']).name == '_Unwind_Resume'):
        raise AssertionError()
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
            if not (self.cleaning and self.regs[x.RDI] == EXCEPTION):
                raise AssertionError()
            raise Resumed
        return super().step(op)

    def on_dealloc(self, m):
        if not self.cleaning:
            return super().on_dealloc(m)
        if not (m.regs[x.RDX] == 0):
            raise AssertionError()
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
                if not ([self.memory.read(VAULT + i, 8) for i in (0, 8, 24)] == [2, 0, 0]):
                    raise AssertionError()
            if late:
                for off, cap, key in [(0x28, ncap, 'VM_NEW_NAME_PTR'), (0x40, dcap, 'VM_NEW_DESC_PTR')]:
                    if cap:
                        if not (self.memory.read(VAULT + off, 8) == rig[key]):
                            raise AssertionError()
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


def main():
    target = unwind.load_target()
    if not (unwind.SHA256 == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'):
        raise AssertionError()
    print('RE-001-i3925-vaults-modify-unwind', unwind.SHA256, 'capstone', capstone.__version__)
    pads, tail = inspect(target)
    image = x.Image(target.data)
    if not (image.exact_fde(START) == (START, END)):
        raise AssertionError()
    if not (image.relative()[0x64df4a0] == 0x635de30):
        raise AssertionError()
    if not (image.exact_fde(0x635de30) == (0x635de30, 0x635ded5)):
        raise AssertionError()
    vm = Fault(image)
    vm.site, vm.cleaning = None, False
    vm.eval_case(rig['vm_base_case'](convert=True, act_name_len=5, act_desc_len=15))
    if not (ASSIGN not in vm.seen and vm.drop_rel_calls == 0):
        raise AssertionError()
    print('normal conversion skips 0x44ad217')
    vm.seen.clear()
    digest, raw = build()
    if not ((digest, raw) == build()):
        raise AssertionError()
    print('two equal probes', digest)
    cases = []
    for site, pad in sorted(pads.items()):
        stage = 0 if site in EARLY else 1 if site == ASSIGN else 2
        for i, (n, d) in enumerate(itertools.product((None, 0, 32), (None, 0, 64))):
            if stage == 2 and (n == 0 or d == 0):
                continue  # length rejection precedes late calls
            got = vm.observe(site, pad, n, d)
            want = raw.splitlines()[stage * 9 + i]
            if not (got == want):
                raise AssertionError((site, n, d, got, want))
            print(hex(site), n, d, got)
            cases.append(((site, pad, n, d), want))
    if not (vm.seen >= tail and len(tail) == 31 and len(cases) == 60):
        raise AssertionError()
    if not (sum(args[0] == ASSIGN for args, _ in cases) == 9):
        raise AssertionError()
    print(len(cases), 'outcomes matched,', len(tail), 'cleanup instructions including forced assignment')
    for address in (0x44ad998, 0x44ad9b8):
        if not (target.body(address, 1) == b'\x74'):
            raise AssertionError()
        mutant = Fault(image, {address: 0x75})
        diffs = sum(mutant.observe(*args) != expect for args, expect in cases)
        print('reversed branch', hex(address), 'changed', diffs)
        if not (diffs == len(cases)):
            raise AssertionError()


if __name__ == '__main__':
    main()
