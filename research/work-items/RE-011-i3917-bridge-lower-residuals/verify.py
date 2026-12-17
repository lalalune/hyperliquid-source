"""Reconcile the eight historical bridge-bracketed FDEs below 0x3000000."""
import csv
import hashlib
from pathlib import Path
import struct
import subprocess
import sys

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import fde_extents
from byte_progress import load_registry

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
POSITIVE = HERE.parent / 'RE-011-i3917-bridge-event-id-buffer'
LEDGER = HERE.parent / 'RE-001-node115-fde-residual-ledger/residual.tsv'
VAULT = (0x2862730, 0x2863220, 0x2863d20, 0x2863eb0, 0x2863fa0)
BRIDGE = 0x291f850
EVM = (0x29a0440, 0x29a0530)


def check(ok, message):
    if not ok:
        raise ValueError(message)


def main():
    node = ROOT / 'artifacts/node/115/hl-node'
    raw = node.read_bytes()
    check(hashlib.sha256(raw).hexdigest() == SHA, 'node digest')
    print(HERE.name, SHA, 'Capstone', capstone.__version__, flush=True)
    _, fdes, _ = fde_extents(raw)
    ends = {r['start']: r['end'] for r in fdes if r['section'] == '.text'}
    with LEDGER.open() as stream:
        leads = {int(r['start_va'], 16): int(r['end_va'], 16)
                 for r in csv.DictReader(stream, delimiter='\t')
                 if r['same_neighbour_attribution_inference'] == 'first-party:bridge'
                 and int(r['start_va'], 16) < 0x3000000}
    check(tuple(leads) == VAULT + (BRIDGE,) + EVM, 'historical set')
    check(all(ends[a] == e for a, e in leads.items()), 'historical extent')
    wins = [w for w in load_registry(ROOT)['windows'] if w['target'] == 'node115']
    for start, end in leads.items():
        matches = [w for w in wins if w['start'] < end and start < w['end']]
        check(len(matches) <= 1 and all((w['start'], w['end']) == (start, end)
                                       for w in matches), 'registry overlap')
        print(hex(start), end-start, [w['component'] for w in matches])
    with node.open('rb') as f:
        elf = ELFFile(f)
        rel = {r['r_offset']: r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
               if r['r_info_type'] == 8 and r['r_info_sym'] == 0}
        sections = {s.name: (s['sh_addr'], s['sh_offset'], s['sh_size'])
                    for s in elf.iter_sections()}
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    cache = {}
    controls = []

    def equal(actual, expected, damaged, label):
        check(actual == expected, label)
        controls.append((label, damaged, expected))

    def read(sec, a, n):
        base, off, size = sections[sec]
        check(base <= a and a+n <= base+size, sec)
        p = off+a-base
        return raw[p:p+n]

    def insn(owner, site):
        if owner not in cache:
            data = read('.text', owner, ends[owner]-owner)
            cache[owner] = {i.address: i for i in md.disasm(data, owner)}
            check(sum(i.size for i in cache[owner].values()) == len(data), hex(owner))
        return cache[owner][site]

    def edge(owner, site, expected, op='call'):
        i = insn(owner, site)
        check(i.mnemonic == op, hex(site))
        def destination(instruction):
            if op == 'lea':
                check(instruction.operands[1].mem.base == capstone.x86.X86_REG_RIP, 'addressing')
                return instruction.address+instruction.size+instruction.disp
            check(instruction.operands[0].type == capstone.x86.X86_OP_IMM and expected in ends,
                  'entry')
            return instruction.operands[0].imm

        dest = destination(i)
        altered = bytearray(i.bytes)
        altered[i.disp_offset if op == 'lea' else i.imm_offset] ^= 1
        wrong, = md.disasm(altered, site)
        equal(dest, expected, destination(wrong), hex(site))
        print(hex(owner), hex(site), op, hex(dest))

    def literal(owner, site, addr, value):
        edge(owner, site, addr, 'lea')
        data = read('.rodata', addr, len(value))
        equal(data, value, bytes([data[0]^1])+data[1:], hex(addr))

    def method(base, expected, other):
        header = struct.unpack('<QQQ', read('.data.rel.ro', base, 24))
        check(header == (0, 0, 1) and expected in ends, 'visitor vtable')
        equal(rel[base+24], expected, other, 'visitor method')

    # Two JSON visitor calls in the same deserialize_struct, for '{' and '['.
    for site, token in [(0x1ed3f90, ord('[')), (0x1ed3f99, ord('{'))]:
        cmp = insn(0x1ed3f10, site)
        check(cmp.mnemonic == 'cmp' and cmp.operands[1].imm == token, 'JSON token')
    edge(0x1ed3f10, 0x1ed3fdc, 0x2863220)
    edge(0x1ed3f10, 0x1ed4067, 0x2863eb0)
    for owner, site in [(0x2862730, 0x2862839), (0x2863220, 0x2863355),
                        (0x2863fa0, 0x286401b), (0x2867730, 0x2867759)]:
        literal(owner, site, 0x5fe8dc, b'VaultRelationship')
    edge(0x2863220, 0x286375e, 0x2867730)
    edge(0x2863eb0, 0x2863f43, 0x2867730)
    literal(0x2867730, 0x28681e8, 0x5feb6e, b'childAddresses')
    for owner, site in [(0x2863d20, 0x2863dbd), (0x2863eb0, 0x2863f6a)]:
        edge(owner, site, 0x643bb58, 'lea')
    method(0x643bb58, 0x292dd30, 0x29b02b0)
    literal(0x292dd30, 0x292dd3b, 0x7d0aac, b'adjacently tagged enum VaultRelationship')

    # Receipt writer passes blobGasPrice to a key/value adapter with a tail jump.
    literal(0x299db20, 0x299de37, 0x601d8d, b'blobGasPrice')
    edge(0x299db20, 0x299de4b, 0x2596350)
    edge(0x2596350, 0x25963d1, 0x29a0440, 'jmp')
    literal(0x29a0440, 0x29a04d0, 0x459f48, b'null')
    edge(0x29a0440, 0x29a0472, 0x29fcf00, 'lea')
    literal(0x29fcf00, 0x29fcf15, 0x455d40, b'0123456789abcdef')
    literal(0x29fcf00, 0x29fcf85, 0x4790cd, b'0x')

    # Two separate readers share the optional hex quantity decoder.
    for site in [0x1e26d90, 0x1e27188, 0x1e27252]:
        edge(0x1e26230, site, 0x29a0530)
    for site in [0x1e5efe4, 0x1e5f02e, 0x1e5f650, 0x1e5fcc0]:
        edge(0x1e5e8e0, site, 0x29a0530)
    literal(0x1e26230, 0x1e2830f, 0x459ac8, b'gasPrice')
    literal(0x1e5e8e0, 0x1e60818, 0x5d3d34, b'blobBaseFee')
    edge(0x29a0530, 0x29a0608, 0x29ffb40)
    edge(0x29ffb40, 0x29ffffb, 0x6440ec8, 'lea')
    method(0x6440ec8, 0x29b02b0, 0x292dd30)
    check(insn(0x29b02b0, 0x29b02bb).op_str == 'qword ptr [rsp], 8', 'hex width')
    literal(0x29b02b0, 0x29b02d7, 0x4422d4, b'\x02a \xc0\x10 byte hex string')
    for label, damaged, expected in controls:
        try:
            check(damaged == expected, label)
        except ValueError:
            continue
        raise RuntimeError('accepted damaged ' + label)
    print('Witness controls rejected', len(controls), flush=True)
    subprocess.run([sys.executable, str(POSITIVE / 'verify.py')], check=True)
    print('Lower historical leads', len(leads), sum(e-a for a, e in leads.items()),
          'bytes. Bridge comparison', ends[BRIDGE]-BRIDGE,
          'vault witnesses', sum(ends[a]-a for a in VAULT),
          'EVM witnesses', sum(ends[a]-a for a in EVM))


if __name__ == '__main__':
    main()
