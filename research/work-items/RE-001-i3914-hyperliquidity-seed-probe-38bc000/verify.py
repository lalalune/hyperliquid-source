#!/usr/bin/env python3
"""Re-derive the claims of this packet from the pinned node #115 ELF and the stored probe body.

verify.py             check the target facts and the recorded comparison
verify.py --rebuild D build the probe with build.sh into D and require the stored probe body
verify.py --write     refresh records.json (and probe.bin / probe-relocs.json with --rebuild)
"""
import argparse, difflib, glob, hashlib, json, re, struct, subprocess, sys
from pathlib import Path
from capstone import CS_ARCH_X86, CS_GRP_JUMP, CS_MODE_64, Cs
from capstone.x86 import X86_OP_IMM
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ELF = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START = 0x38bc000
MD = Cs(CS_ARCH_X86, CS_MODE_64)
MD.detail = True


def fde_extent(elf, image, va):
    """(start, end) of the FDE covering va, through the .eh_frame_hdr search table."""
    hdr, eh = elf.get_section_by_name('.eh_frame_hdr'), elf.get_section_by_name('.eh_frame')
    base, off = hdr['sh_addr'], hdr['sh_offset']
    if not (image[off:off + 4] == bytes((1, 0x1b, 3, 0x3b))):
        raise AssertionError('unexpected .eh_frame_hdr encoding')
    count = struct.unpack_from('<I', image, off + 8)[0]
    lo, hi = 0, count
    while lo < hi:
        mid = (lo + hi) // 2
        if base + struct.unpack_from('<i', image, off + 12 + 8 * mid)[0] <= va:
            lo = mid + 1
        else:
            hi = mid
    start, fde = struct.unpack_from('<ii', image, off + 12 + 8 * (lo - 1))
    at = base + fde - eh['sh_addr'] + eh['sh_offset']
    rel, size = struct.unpack_from('<iI', image, at + 8)
    begin = base + fde + 8 + rel
    if not (begin == base + start):
        raise AssertionError()
    return begin, begin + size


def norm(buf):
    """Instruction text with branch targets, direct callees and RIP displacements masked, nothing else."""
    out = []
    for i in MD.disasm(buf, 0):
        text = f'{i.mnemonic} {i.op_str}'
        if i.group(CS_GRP_JUMP) and i.operands and i.operands[0].type == X86_OP_IMM:
            text = f'{i.mnemonic} L'
        elif i.mnemonic == 'call' and i.operands[0].type == X86_OP_IMM:
            text = 'call D'
        out.append((i.address, re.sub(r'\[rip(?: [+-] 0x[0-9a-f]+)?\]', '[rip]', text).strip()))
    if not (sum(len(i.bytes) for i in MD.disasm(buf, 0)) == len(buf)):
        raise AssertionError('undecoded bytes')
    return out


def compare(target, probe):
    x, y = norm(target), norm(probe)
    sm = difflib.SequenceMatcher(None, [s for _, s in x], [s for _, s in y], autojunk=False)
    groups = [{'target_offset': hex(x[i1][0]) if i1 < len(x) else None, 'target': [s for _, s in x[i1:i2]],
               'probe_offset': hex(y[j1][0]) if j1 < len(y) else None, 'probe': [s for _, s in y[j1:j2]]}
              for tag, i1, i2, j1, j2 in sm.get_opcodes() if tag != 'equal']
    equal = sum(m.size for m in sm.get_matching_blocks())
    return {'target_bytes': len(target), 'target_instructions': len(x), 'probe_bytes': len(probe),
            'probe_instructions': len(y), 'equal_instructions': equal,
            'target_instructions_unmatched': len(x) - equal, 'differences': groups}


def probe_body(out):
    for obj in sorted(glob.glob(f'{out}/*.o')):
        with open(obj, 'rb') as fh:
            elf = ELFFile(fh)
            table = elf.get_section_by_name('.symtab')
            for s in table.iter_symbols() if table else ():
                if 'Hyperliquidity4seed' in s.name and s['st_info']['type'] == 'STT_FUNC' and s['st_size']:
                    sec = elf.get_section(s['st_shndx'])
                    rela = elf.get_section_by_name('.rela' + sec.name)
                    rel = sorted((r['r_offset'] - s['st_value'], r['r_info_type'],
                                  re.sub(r'17h[0-9a-f]{16}E', 'E', table.get_symbol(r['r_info_sym']).name))
                                 for r in rela.iter_relocations())
                    return sec.data()[s['st_value']:s['st_value'] + s['st_size']], rel
    sys.exit('probe symbol not found')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--rebuild')
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    image = ELF.read_bytes()
    if not (hashlib.sha256(image).hexdigest() == SHA):
        raise AssertionError('not node #115')
    with ELF.open('rb') as fh:
        elf = ELFFile(fh)
        start, end = fde_extent(elf, image, START)
        text = elf.get_section_by_name('.text')
        at = text['sh_offset'] + start - text['sh_addr']
    if not (start == START):
        raise AssertionError()
    target = image[at:at + end - start]
    if args.rebuild:
        subprocess.run(['sh', str(HERE / 'build.sh'), args.rebuild], check=True)
        body, rel = probe_body(args.rebuild)
        if args.write:
            (HERE / 'probe.bin').write_bytes(body)
        if not (body == (HERE / 'probe.bin').read_bytes()):
            raise AssertionError('rebuild differs from probe.bin')
        print(f'rebuild: {len(body)} bytes equal to probe.bin, {len(rel)} relocations')
    probe = (HERE / 'probe.bin').read_bytes()
    got = {'schema': 1, 'target_sha256': SHA, 'start': hex(start), 'end': hex(end),
           'target_body_sha256': hashlib.sha256(target).hexdigest(),
           'probe_body_sha256': hashlib.sha256(probe).hexdigest(), 'identical': target == probe,
           'comparison': compare(target, probe)}
    # Target facts the README uses, as exact normalized instruction runs at their offsets.
    lines = dict(norm(target))
    order = list(lines.items())
    def run(offset, *want):
        k = next(n for n, (a, _) in enumerate(order) if a == offset)
        have = tuple(s for _, s in order[k:k + len(want)])
        if not (have == want):
            raise AssertionError((hex(offset), have))
    run(0x11, 'mov rbx, qword ptr [rdx + 8]', 'mov qword ptr [rsp + 0xc8], rbx', 'mov r9, qword ptr [rdx]',
        'mov r12, qword ptr [rdx + 0x10]', 'mov qword ptr [rsp + 0xd0], r12', 'mov r13, qword ptr [rdx + 0x18]',
        'mov rax, qword ptr [rdx + 0x20]', 'mov qword ptr [rsp + 0xd8], rax')
    run(0x5f7, 'seto dl', 'not dl', 'cmp rax, 0xf4240', 'setb al', 'test dl, al', 'jne L')
    run(0x695, 'mov rax, qword ptr [rsp + 0x30]', 'add r12, 2', 'cmp rax, r12', 'jl L', 'test rax, rax', 'je L')
    run(0x80c, 'lea rcx, [rsp + 0x70]', 'lea rax, [rcx + rax*8]', 'mov rbp, qword ptr [rax + 8]',
        'mov rax, qword ptr [rax + 0x10]', 'mov qword ptr [rsp + 0x50], rax')
    if not (not got['identical']):
        raise AssertionError()
    # Controls: a one-byte edit of an immediate and a truncated extent must both change the comparison.
    base = got['comparison']
    bad = bytearray(target); bad[0x5fe] ^= 1
    if not (compare(bytes(bad), probe)['equal_instructions'] < base['equal_instructions']):
        raise AssertionError('edit control')
    if not (compare(target[:-5], probe)['target_instructions'] < base['target_instructions']):
        raise AssertionError('extent control')
    path = HERE / 'records.json'
    if args.write:
        path.write_text(json.dumps(got, indent=1) + '\n')
    if not (json.loads(path.read_text()) == got):
        raise AssertionError('records.json is stale')
    c = base
    print(f"target {start:#x}..{end:#x}: {c['target_bytes']} bytes, {c['target_instructions']} instructions")
    print(f"probe: {c['probe_bytes']} bytes, {c['probe_instructions']} instructions, "
          f"{c['equal_instructions']} equal in order, {len(c['differences'])} differing groups; NOT identical")
    print('ok')


if __name__ == '__main__':
    main()
