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
    assert image[off:off + 4] == bytes((1, 0x1b, 3, 0x3b)), 'unexpected .eh_frame_hdr encoding'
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
    assert begin == base + start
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
    assert sum(len(i.bytes) for i in MD.disasm(buf, 0)) == len(buf), 'undecoded bytes'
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


EXPECTED_README_MD_EXACT = ['# RE-001 #3914: how close does a plain Rust rebuild of the Hyperliquidity seed check 0x38bc000 get?', '', 'Result: **not identical**. The probe is 2,706 bytes / 588 instructions against 2,705 / 589; 570 of the 589 target', 'instructions are equal in order. Three independent differences remain, all located below. No byte window is', 'registered and no gate is requested.', '', '- Component ID: `l1-shared`', '- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,', '  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`', '- Source commit / reference commit: written on `38046214e1`; semantics from the packet', '  `exchange-hyperliquidity-seed-115`; no reference source was copied', '- Claim status: observation (extent, comparison, instruction runs checked by `verify.py`); inference (source shapes);', '  unresolved (the three differences, and the reason for the branch weight described below)', '- Scope included: the body at `0x38bc000..0x38bca91` (one FDE). Excluded: its callees (stand-ins with the same', '  signatures), relocation targets, the landing-pad table and the vtable/data cells it refers to', '', '## Reproduce', '', 'From the repository root, with rustc 1.95.0, `capstone` and `pyelftools`; nothing from the node is executed:', '', '```', 'python3 research/work-items/RE-001-i3914-hyperliquidity-seed-probe-38bc000/verify.py', 'python3 research/work-items/RE-001-i3914-hyperliquidity-seed-probe-38bc000/verify.py --rebuild work/seed-probe', '(cd research/work-items/RE-001-i3914-hyperliquidity-seed-probe-38bc000 && sha256sum -c MANIFEST.sha256)', '```', '', '`--rebuild` runs `build.sh` (release, 16 codegen units, ThinLTO, overflow checks, **no** `-Cllvm-args`) and requires the', 'result to equal `probe.bin` byte for byte. Coordinates below are offsets from `0x38bc000`.', '', '## Evidence', '', '`records.json` holds the extent, body hashes and every differing instruction group. Only branch targets, direct callee', 'displacements and RIP displacements are masked; registers, stack slots and immediates are compared. An indirect call', 'through the GOT and a direct call are kept distinct.', '', 'Target facts that fix the source shape (instruction runs asserted by `verify.py`):', '', '| offset | observation | what it needs in Rust (inference) |', '| --- | --- | --- |', '| `+0x11` | `spot` is loaded and stored before `start_px` and `sz` are loaded; `sz`, `seeded` follow the same pattern | the request fields are bound one after another, `spot` first |', '| `+0x5f7` | `seto; not; cmp; setb; test; jne` | first order value test as `checked_mul(..).map_or(false, \\|x\\| x < 1_000_000)`; `is_some_and` gives `setae; or; je` |', '| `+0x695` | replaced value: `cap < MIN + 2`, then `cap == 0`, as two tests | `insert` returns `Option<Option<Range>>` and the B-tree code is in another codegen unit |', '| `+0x7c2..` | the two-element price loop stays a loop with the token bound tested inside | the token accessor lives in the module of the metadata type, so it is only inlined after the loop passes |', '', '## Remaining differences', '', '| # | target | probe | reading |', '| --- | --- | --- | --- |', '| 1 | `+0x8d2`: the "order value" refusal and shared range drop sit after the price loop | same 11 instructions at `+0x74c`, before it | block placement only |', '| 2 | `+0x811`: `lea rax, [rcx+rax*8]`, then both band limits read through `rax`; low limit kept in `rbp` | both limits read with full addressing, high limit in `rbp` | the only difference in instruction selection; also explains `+0x87e` |', '| 3 | `+0xa33`: the saturated product block follows the token `unwrap` panic | precedes it | block placement only |', '', 'One hint in the probe is **not** established by the target: the market-cap refusal goes through a `#[cold]` constructor.', 'It raises the estimated frequency of the loop, and with it every register and stack slot outside difference 2 agrees.', 'Without it the same source gives 468 equal instructions. Differences 1 and 3 have the same nature, so the node very', 'probably has some other branch weight here that this packet does not identify.', '', 'Tried and rejected during this work (one-off measurements, not re-run by `verify.py`): `#[cold]` on the argument getter', '(405 equal), on the "price too small" refusal (543) and on the "order value" refusal (579 equal instructions, but that', 'block is then duplicated at the end and the body is 2,730 bytes); the per-price check as its own function or closure', '(at most 406; 521 when forced inline, on a slightly earlier source); the band test in another codegen unit (at most 471,', 'the loop is unrolled); limits as tuple, array, struct or `Range` (no change); `-likely-branch-weight=500` (455 against 467', 'for the source it was tried on). `-unroll-threshold=50` helped early sources that this one replaces; it is not used and was', 'not measured on the final source. These scores come from sources that differ in small ways, so compare them only roughly.', '', '## Implementation and comparison', '', '`seed.rs` is a comparison probe with stand-in callees, not product code; the Rust model of the behaviour remains', '`src/l1-shared/src/hyperliquidity.rs::validate_hyperliquidity_seed`, which this packet does not change. Relocation,', 'helper, data and unwind closure were not compared. Controls in `verify.py`: a one-bit edit of an immediate and a', 'shortened extent must both change the comparison.', '', '## Results and limitations', '', '- 570 / 589 target instructions equal in order; 19 unmatched, in 6 groups that come from the 3 differences above.', '- The instruction score is a distance, not a coverage figure: none of the 2,705 bytes counts as matched.', '- `l1-shared` identity stays open.', '', 'Next question: which source form lets the band limits be loaded in a block after the price test (difference 2)? The', 'element pointer must then cross a block boundary before instruction selection.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch(open(_exact_dir / 'README.md').read().splitlines()):
        raise AssertionError('README.md exact mismatch')
    ap = argparse.ArgumentParser()
    ap.add_argument('--rebuild')
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    image = ELF.read_bytes()
    assert hashlib.sha256(image).hexdigest() == SHA, 'not node #115'
    with ELF.open('rb') as fh:
        elf = ELFFile(fh)
        start, end = fde_extent(elf, image, START)
        text = elf.get_section_by_name('.text')
        at = text['sh_offset'] + start - text['sh_addr']
    assert start == START
    target = image[at:at + end - start]
    if args.rebuild:
        subprocess.run(['sh', str(HERE / 'build.sh'), args.rebuild], check=True)
        body, rel = probe_body(args.rebuild)
        if args.write:
            (HERE / 'probe.bin').write_bytes(body)
        assert body == (HERE / 'probe.bin').read_bytes(), 'rebuild differs from probe.bin'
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
        assert have == want, (hex(offset), have)
    run(0x11, 'mov rbx, qword ptr [rdx + 8]', 'mov qword ptr [rsp + 0xc8], rbx', 'mov r9, qword ptr [rdx]',
        'mov r12, qword ptr [rdx + 0x10]', 'mov qword ptr [rsp + 0xd0], r12', 'mov r13, qword ptr [rdx + 0x18]',
        'mov rax, qword ptr [rdx + 0x20]', 'mov qword ptr [rsp + 0xd8], rax')
    run(0x5f7, 'seto dl', 'not dl', 'cmp rax, 0xf4240', 'setb al', 'test dl, al', 'jne L')
    run(0x695, 'mov rax, qword ptr [rsp + 0x30]', 'add r12, 2', 'cmp rax, r12', 'jl L', 'test rax, rax', 'je L')
    run(0x80c, 'lea rcx, [rsp + 0x70]', 'lea rax, [rcx + rax*8]', 'mov rbp, qword ptr [rax + 8]',
        'mov rax, qword ptr [rax + 0x10]', 'mov qword ptr [rsp + 0x50], rax')
    assert not got['identical']
    # Controls: a one-byte edit of an immediate and a truncated extent must both change the comparison.
    base = got['comparison']
    bad = bytearray(target); bad[0x5fe] ^= 1
    assert compare(bytes(bad), probe)['equal_instructions'] < base['equal_instructions'], 'edit control'
    assert compare(target[:-5], probe)['target_instructions'] < base['target_instructions'], 'extent control'
    path = HERE / 'records.json'
    if args.write:
        path.write_text(json.dumps(got, indent=1) + '\n')
    assert json.loads(path.read_text()) == got, 'records.json is stale'
    c = base
    print(f"target {start:#x}..{end:#x}: {c['target_bytes']} bytes, {c['target_instructions']} instructions")
    print(f"probe: {c['probe_bytes']} bytes, {c['probe_instructions']} instructions, "
          f"{c['equal_instructions']} equal in order, {len(c['differences'])} differing groups; NOT identical")
    print('ok')


if __name__ == '__main__':
    main()
