#!/usr/bin/env python3
"""Static #115 whole-FDE comparison; execute authored tests only. MIT."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import fde_extents

DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
HELPER = 0x29e6c90
SYMBOL = 'drop_archive_point'
ROWS = [
    ('cleanup_block_by_hash', 0x29e6c60, [0x160, 0x14a, 0x131], 0x60,
     [(0x2a23350, 0x2a238b7, 'eth_getBlockByHash')]),
    ('cleanup_transaction_by_hash', 0x29e6db0, [0x170, 0x139, 0x121], 0x50,
     [(0x2a267a0, 0x2a26d14, 'eth_getTransactionByHash')]),
    ('cleanup_count_by_hash', 0x29e7470, [0x160, 0x149, 0x131], 0x60,
     [(0x2a28c80, 0x2a292e8, 'eth_getBlockTransactionCountByHash')]),
    ('cleanup_indexed_by_hash', 0x29e7640, [0x178, 0x139, 0x121], 0x50,
     [(0x2a28300, 0x2a288b5, 'eth_getSystemTxsByBlockHash'),
      (0x2a29760, 0x2a29cfa, 'eth_getTransactionByBlockHashAndIndex')]),
]
FLAGS = ['--edition=2021', '--crate-type=lib', '--crate-name=nested_read_cleanup',
         '--emit=obj', '-Copt-level=3', '-Coverflow-checks=yes',
         '-Crelocation-model=static', '-Ccodegen-units=1']
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
CS.detail = True


def _strict_object_pairs_222_0134(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def run(cmd):
    return subprocess.check_output([str(x) for x in cmd], cwd=ROOT, stderr=subprocess.STDOUT).decode()


def build(source, folder, flags=FLAGS):
    folder.mkdir(parents=True)
    obj = folder / 'candidate.o'
    run(['rustc', '+1.95.0', *flags, source, '-o', obj])
    elf = ELFFile(io.BytesIO(obj.read_bytes()))
    symtab = elf.get_section_by_name('.symtab')
    out = {}
    for name, *_ in ROWS:
        syms = [s for s in symtab.iter_symbols() if s.name == name]
        require(len(syms) == 1, 'unique source symbol')
        s = syms[0]
        section = elf.get_section(s['st_shndx'])
        require(s['st_value'] == 0 and s['st_size'] == section['sh_size'], 'complete source section')
        rels = []
        for sec in elf.iter_sections():
            if sec['sh_type'] != 'SHT_RELA' or sec['sh_info'] != s['st_shndx']:
                continue
            symbols = elf.get_section(sec['sh_link'])
            for r in sec.iter_relocations():
                symbol = symbols.get_symbol(r['r_info_sym'])
                require(symbol['st_shndx'] == 'SHN_UNDEF', 'callee must stay an unresolved boundary, not a mock')
                rels.append(dict(offset=r['r_offset'], width=4, type=r['r_info_type'],
                                 addend=r['r_addend'], symbol=symbol.name))
        out[name] = (section.data(), sorted(rels, key=lambda x: x['offset']))
    return out


def compare(source, target, rels, start):
    require(len(source) == len(target) == 37, 'complete 37-byte extents')
    require(rels == [dict(offset=32, width=4, type=4, addend=-4, symbol=SYMBOL)],
            'one actual R_X86_64_PLT32 relocation to the archive cleanup boundary')
    require(source[31] == target[31] == 0xe9, 'direct tail jump')
    require(start + 36 + struct.unpack_from('<i', target, 32)[0] == HELPER,
            'one-to-one destination binding; wrong callee')
    differences = [i for i, (a, b) in enumerate(zip(source, target)) if a != b]
    require(all(32 <= i < 36 for i in differences), 'non-relocation difference')
    return differences


def rejected(fn, label):
    try:
        fn()
    except (ValueError, KeyError):
        return
    raise ValueError('negative control accepted: ' + label)


def asm(blob, base):
    return '\n'.join(f'{i.address:#x} {i.bytes.hex():20} {i.mnemonic} {i.op_str}'
                     for i in CS.disasm(blob, base)) + '\n'


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--rebuild', action='store_true')
    ap.add_argument('--write', action='store_true', help='refresh records from two fresh compiler objects')
    args = ap.parse_args()
    require(not args.write or args.rebuild, '--write requires --rebuild')
    data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    require(sha(data) == DIGEST, 'target digest')
    elf = ELFFile(io.BytesIO(data))
    section = elf.get_section_by_name('.text')
    raw, base = section.data(), section['sh_addr']
    def at(va, size):
        require(base <= va and va + size <= base + len(raw), '.text membership')
        return raw[va-base:va-base+size]
    _, fdes, _ = fde_extents(data)
    by_start = {f['start']: f for f in fdes}
    helper = by_start[HELPER]
    require(helper['end'] == 0x29e6d7b, 'helper full FDE')
    sources = {}
    controls = 0
    with tempfile.TemporaryDirectory(prefix='cleanup-', dir=ROOT / 'work') as tmp:
        tmp = Path(tmp)
        if args.rebuild:
            source = HERE / 'harness/src/lib.rs'
            sources = build(source, tmp / 'a')
            require(sources == build(source, tmp / 'b'), 'two independent object builds')
            print('PASS two clean rustc 1.95.0 object builds; no linked target operands')
        old = None if args.write else json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_222_0134)
        saved = b'' if args.write else (HERE / 'bodies.bin').read_bytes()
        records, blob = [], bytearray()
        target_asm, source_asm = '', ''
        for idx, (name, start, offsets, child, callers) in enumerate(ROWS):
            fde = by_start[start]
            require(fde['end'] == start + 37 and fde['section'] == '.text', 'exact target FDE')
            target = at(start, 37)
            if args.rebuild:
                source, rels = sources[name]
            else:
                r = old['records'][idx]
                source, rels = saved[r['source_offset']:r['source_offset']+37], r['relocations']
            differences = compare(source, target, rels, start)
            insns = list(CS.disasm(target, start))
            require(sum(i.size for i in insns) == 37 and len(insns) == 9, 'complete linear decode')
            # Independently check the observed branch contract, including early exit.
            for k, off in enumerate(offsets):
                ins, branch = insns[2*k:2*k+2]
                require(ins.mnemonic == 'cmp' and ins.operands[0].mem.disp == off
                        and ins.operands[1].imm == 3, 'state predicate')
                require(branch.mnemonic == 'jne' and branch.operands[0].imm == start+36, 'short-circuit return')
            require(insns[6].mnemonic == 'add' and insns[6].operands[1].imm == child, 'child pointer')
            require(insns[8].mnemonic == 'ret', 'return')
            # There are no referenced literals, vtables or jump tables in these FDEs.
            require(not any(o.type == capstone.x86.X86_OP_MEM and o.mem.base == capstone.x86.X86_REG_RIP
                            for i in insns for o in i.operands), 'no hidden data references')
            edges = []
            for parent, site, method in callers:
                pfde = by_start[parent]
                require(parent <= site < pfde['end'], 'caller inside its full FDE')
                call = at(site, 5)
                require(call[0] == 0xe8 and site+5+struct.unpack_from('<i', call, 1)[0] == start, 'caller edge')
                edges.append(dict(parent_fde=pfde, callsite=site, bytes=call.hex(), method_inferred_from_prior_join=method))
            for pos in range(37):
                if 32 <= pos < 36:
                    continue
                broken = bytearray(source); broken[pos] ^= 1
                rejected(lambda: compare(broken, target, rels, start), 'source opcode/layout flip')
                controls += 1
            broken = bytearray(target); broken[32] ^= 1
            rejected(lambda: compare(source, broken, rels, start), 'changed callee under mask')
            badrels = [dict(rels[0], symbol='different_cleanup')]
            rejected(lambda: compare(source, target, badrels, start), 'wrong symbol')
            rejected(lambda: compare(source, target, [], start), 'missing relocation')
            rejected(lambda: compare(source[:-1], target, rels, start), 'truncated body')
            controls += 4
            records.append(dict(symbol=name, start=start, end=start+37, fde=fde,
                state_offsets=offsets, child_offset=child, source_offset=len(blob), size=37,
                source_body_sha256=sha(source), target_body_sha256=sha(target),
                raw_difference_offsets=differences, raw_equal_bytes=37-len(differences),
                non_relocation_difference_offsets=[], relocation_qualified=True,
                relocations=rels, relocation_map=[dict(symbol=SYMBOL, offset=32, target_destination=HELPER)],
                callers=edges, data_references=[]))
            blob.extend(source)
            target_asm += f'\n{name}\n' + asm(target, start)
            source_asm += f'\n{name}\n' + asm(source, 0)
            print(f'PASS {name} {start:#x}..{start+37:#x}: 37 B; {37-len(differences)} raw equal; 0 non-reloc diffs')
        variants = []
        if args.rebuild:
            pic = build(HERE / 'harness/src/lib.rs', tmp / 'default-pic',
                        [flag for flag in FLAGS if flag != '-Crelocation-model=static'])
            for name, start, *_ in ROWS:
                code, rels = pic[name]
                require(len(code) == 38, 'default PIC negative extent')
                rejected(lambda: compare(code, at(start, 37), rels, start), 'default PIC')
            print('REJECT default PIC build: 4/4 bodies are 38 B with GOT-indirect tail branch')
            original = (HERE / 'harness/src/lib.rs').read_text()
            for label, src in [
                ('wrong_suspended_tag', original.replace('== 3', '== 2')),
                ('wrong_inner_state_offset', original.replace('add(0x131)', 'add(0x130)').replace('add(0x121)', 'add(0x120)')),
                ('wrong_child_offset', original.replace('drop_archive_point(frame.add(0x60))', 'drop_archive_point(frame.add(0x61))')
                                             .replace('drop_archive_point(frame.add(0x50))', 'drop_archive_point(frame.add(0x51))')),
            ]:
                path = tmp / (label + '.rs'); path.write_text(src)
                built = build(path, tmp / label)
                for name, start, *_ in ROWS:
                    code, rels = built[name]
                    rejected(lambda: compare(code, at(start, 37), rels, start), label + '/' + name)
                variants.append(label)
                print(f'REJECT compiled variant {label}: 4/4 bodies')
        result = dict(schema_version=1, packet=HERE.name, component='evm-rpc', target='node115',
            target_sha256=DIGEST, source_revision='1afde9430f5f86cc4e9a65e4037c18782afec13d',
            compiler=run(['rustc', '+1.95.0', '-vV']).strip(), flags=FLAGS,
            capstone=capstone.__version__, pyelftools=elftools.__version__,
            helper_boundary=dict(symbol=SYMBOL, start=HELPER, end=helper['end'], fde=helper,
                target_body_sha256=sha(at(HELPER, helper['end']-HELPER)),
                status='Unresolved external Rust ABI declaration; helper implementation and unwind identity excluded'),
            summary=dict(windows=4, total_bytes=len(blob), raw_equal_bytes=sum(r['raw_equal_bytes'] for r in records),
                         relocation_fields=4, non_relocation_differences=0, corruption_controls_rejected=controls),
            records=records)
        for filename, value in [('bodies.bin', bytes(blob)), ('target.asm', target_asm.encode()),
                                ('source.asm', source_asm.encode()),
                                ('records.json', (json.dumps(result, indent=2)+'\n').encode())]:
            if args.write:
                (HERE / filename).write_bytes(value)
            else:
                require((HERE / filename).read_bytes() == value, 'saved evidence drift: ' + filename)
        print(f'PASS {controls} corruption controls; single symbol -> single destination across all four bodies')
        print('No captured code executed; no literal/table references; no callee or whole-component identity claim')


if __name__ == '__main__':
    main()
