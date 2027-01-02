"""Replay two order-ID extensions in the same caller, with fresh ELF inputs."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
BASE = HERE.parent / 'RE-006-i3915-orderbook-extend-filter-wave5'
PREFIX = 'node115-re006-filter-pair-'
# Reuse wave 5 binding identities, never the reference functions' bytes.
PAIRS = [(0x233ca60, 0x233c7d0, 0x25f, 0x70, 8),
         (0x233c630, 0x233c2d0, 0x48a, 0x60, 24)]
CALLER = 0x2d34a60


def load(path):
    spec = importlib.util.spec_from_file_location(path.stem, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


v = load(HERE.parent / 'RE-006-node115-whole-orderbook-proof/verify.py')
w5 = load(BASE / 'verify.py')
check, sha = v.check, v.digest


def build():
    objects = {}
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        os.environ['CARGO_BUILD_JOBS'] = '4'
        compiled = w5.build_all(Path(tmp))
        for path in Path(tmp).glob('target/release/deps/*.' + w5.CRATE_UNDERSCORE + '.*.rcgu.o'):
            with path.open('rb') as file:
                obj = v.ELFFile(file)
                fields = obj.get_section_by_name('.rela.eh_frame')
                if not fields:
                    continue
                syms = obj.get_section(fields['sh_link'])
                eh = obj.get_section(fields['sh_info']).data()
                for r in fields.iter_relocations():
                    sym = syms.get_symbol(r['r_info_sym'])
                    if not isinstance(sym['st_shndx'], int):
                        continue
                    sec = obj.get_section(sym['st_shndx'])
                    if 'extend_desugared' not in sec.name:
                        continue
                    check((r['r_info_type'], r['r_addend']) == (2, 0), 'frame relocation')
                    pos = r['r_offset'] - 8
                    cie = pos + 4 - word(eh, pos + 4)
                    check(sec.data() not in objects, 'duplicate object')
                    objects[sec.data()] = (sec.name, record(eh, cie), record(eh, pos))
    return compiled, objects


def word(buf, offset):
    return struct.unpack_from('<I', buf, offset)[0]


def record(buf, offset):
    size = word(buf, offset)
    if offset + 4 + size > len(buf):
        raise ValueError('truncated record')
    return buf[offset:offset + size + 4]


def frame(va, cie, fde):
    addr = v.index[va]
    target = v.data('.eh_frame', addr, len(fde))
    c = addr + 4 - word(target, 4)
    check(cie == v.data('.eh_frame', c, len(cie)), 'CIE')
    check(fde[:4] + fde[12:] == target[:4] + target[12:], 'CFI')
    check(addr + 8 + struct.unpack_from('<i', target, 8)[0] == va, 'initial PC')
    print(f'FDE={addr:#x} CIE={c:#x} CFI={fde[17:].hex()}')


def compare(va, buf):
    check(v.fde(va) == (len(buf), None), 'extent or LSDA')
    check(v.data('.text', va, len(buf)) == buf, 'placed bytes')


def replay():
    target = 'artifacts/node/115/hl-node'
    v.image = (ROOT / target).read_bytes()
    check(sha(v.image) == v.SHA, 'target digest')
    print('node115', v.SHA, 'capstone', v.cs.__version__, 'pyelftools', v.elftools.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
    compiled, objects = build()
    check((compiled, objects) == build(), 'double build')
    catalogue = json.loads((ROOT / 'research/catalogue/byte-coverage.json').read_bytes())['windows']
    v.windows = {w['start']: w for w in catalogue}
    by_id = {w['id']: w for w in catalogue}
    windows, results, blob = [], [], bytearray()
    with (ROOT / target).open('rb') as file:
        v.elf = v.ELFFile(file)
        v.index = v.unwind_index()
        caller = v.decode(CALLER, v.data('.text', CALLER, v.fde(CALLER)[0]))
        normal = v.reachable(CALLER, caller, [0])
        # Trace the common predicate and the key stream after both extensions.
        for k, asm in [
            (0x30, 'mov qword ptr [rsp + 0x50], rdx'),
            (0x35, 'mov qword ptr [rsp + 0x58], rcx'),
            (0x3a, 'lea rax, [rsp + 0x50]'),
            (0x3f, 'mov qword ptr [rsp + 0x38], rax'),
            (0x44, 'mov qword ptr [rsp + 0x18], 0'),
            (0x4d, 'mov qword ptr [rsp + 0x20], 8'),
            (0x56, 'mov qword ptr [rsp + 0x28], 0'),
            (0x498, 'mov rbp, qword ptr [rsp + 0x20]'),
            (0x49d, 'mov r14, qword ptr [rsp + 0x28]'),
            (0x4a5, 'je 0x2d34f53'),
            (0x4a7, 'shl r14, 3'),
            (0x4c0, 'mov rdx, qword ptr [rbp + r13]'),
            (0x4e5, 'call 0x2d32af0'),
            (0x4ea, 'add r13, 8'),
            (0x4ee, 'cmp r14, r13'),
            (0x4f1, 'jne 0x2d34f20'),
        ]:
            v.expect(caller, k, asm)
            check(k in normal, 'unreachable caller instruction')
        consumer = 0x2d32af0
        sub = v.decode(consumer, v.data('.text', consumer, v.fde(consumer)[0]))
        v.expect(sub, 0x19, 'mov r15, rdx')
        v.expect(sub, 0x45, 'mov rcx, r15')
        v.expect(sub, 0x48, 'call 0x2d2d020')
        print('caller 0x2d34a60 len*8 loop +0x4c0 key -> rdx, +0x4e5 ->',
              '0x2d32af0 -> rcx -> 0x2d2d020')
        for va, twin, site, stride, field in PAIRS:
            spec, = [s for s in w5.SPECS if s['start'] == twin]
            v.registered(twin, 'orderbook')
            if va in v.windows:
                v.registered(va, 'orderbook')
            raw, rels = compiled[spec['id']]
            symbol, cie, fde = objects[raw]
            check(len(raw) == spec['size'] and len(rels) == 2, 'object shape')
            placed = bytearray(raw)
            bindings = {}
            for rel in rels:
                offset = rel['offset']
                check((rel['kind'], rel['addend'], raw[offset-1:offset+4]) ==
                      (4, -4, b'\xe8\0\0\0\0'), 'PLT32')
                key, = [k for k in spec['call_oracles'] if k in rel['symbol']]
                dest = by_id[spec['call_oracles'][key]]['start']
                v.registered(dest, 'foundation')
                bindings[offset - 1] = dest
                struct.pack_into('<i', placed, offset, dest - (va + offset + 4))
            compare(va, placed)
            frame(va, cie, fde)
            ins = v.decode(va, placed)
            reached = v.reachable(va, ins, [0])
            check(all(k in reached or i.mnemonic == 'nop' for k, i in ins.items()), 'CFG')
            check(v.calls(ins) == bindings and len(bindings) == 2, 'call targets')
            check(not any(op.type == v.cs.CS_OP_MEM and op.mem.base == v.cs.x86.X86_REG_RIP
                          for i in ins.values() for op in i.operands), 'RIP data')
            v.expect(ins, 0x45, f'lea rsi, [rdi + {stride:#x}]')
            v.expect(ins, 0xa4, f'mov r9, qword ptr [rax + {field if field < 10 else hex(field)}]')
            v.expect(ins, 0x14d, 'mov rdx, qword ptr [rdx]' if field == 8
                     else 'mov rdx, qword ptr [rdx + 0x10]')
            v.expect(ins, 0xab, 'cmp r9, qword ptr [r8 + 8]')
            v.expect(ins, 0x5c, 'cmp dword ptr [r8], 1')
            v.expect(ins, 0xc5, 'mov qword ptr [rax + r15*8], rbp')
            v.expect(caller, site, f'call {va:#x}')
            check(site in normal, 'caller reachability')
            ctx, dst, arg, base = ((0x248, 0x255, 0x25a, 0x60) if site == 0x25f
                                   else (0x470, 0x47d, 0x482, 0xb0))
            v.expect(caller, ctx, 'lea rax, [rsp + 0x38]')
            v.expect(caller, ctx + 5, f'mov qword ptr [rsp + {base + 0x48:#x}], rax')
            v.expect(caller, dst, 'lea rdi, [rsp + 0x18]')
            v.expect(caller, arg, f'lea rsi, [rsp + {base:#x}]')
            diff = [k for k, (a, b) in enumerate(zip(raw, placed)) if a != b]
            print(f'{CALLER:#x}+{site:#x} -> {va:#x}+{len(raw)} stride={stride} field={field}',
                  'calls', [(hex(k), hex(t)) for k, t in bindings.items()])
            print('double build', sha(raw), 'differences', diff, 'placed', sha(placed), '0 mismatches')
            v.reject('extent or LSDA', lambda: compare(va, placed[:-1]))
            v.reject('CFI', lambda: frame(va, cie, fde[:18] + bytes([fde[18] ^ 1]) + fde[19:]))
            for pos in [0x48, 0xa7, 0xbb, *[r['offset'] for r in rels]]:
                bad = placed.copy()
                bad[pos] ^= 1
                print(f'flip +{pos:#x}')
                v.reject('placed bytes', lambda: compare(va, bad))
            results.append(dict(start=va, reference=twin, symbol=symbol, unlinked=raw.hex(),
                                unlinked_sha256=sha(raw), relocations=rels, calls=bindings,
                                unlinked_differences=diff, cie=cie.hex(), fde=fde.hex()))
            windows.append(dict(id=PREFIX + f'{va:x}', component='orderbook', target='node115',
                                label=f'Filtered order IDs, {stride}-byte pairs at {va:#x}',
                                start=va, end=va + len(raw), target_body_sha256=sha(placed),
                                source_kind='first-party clean-room rebuild',
                                boundary_basis='Complete #115 FDE with caller, CFI and two PLT32 bindings checked',
                                source=dict(path=REL + '/bodies.bin', encoding='binary',
                                            offset=len(blob), body_sha256=sha(placed)),
                                evidence=REL + '/windows.json', relocations=None))
            blob.extend(placed)
    doc = dict(target=dict(path=target, sha256=v.SHA), windows=windows, results=results,
               inputs={f: sha((BASE / f).read_bytes()) for f in
                       ['Cargo.toml', 'Cargo.lock', 'main.rs', 'verify.py']})
    return {'bodies.bin': blob, 'windows.json': (json.dumps(doc, indent=2) + '\n').encode()}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    for filename, data in replay().items():
        if args.write:
            (HERE / filename).write_bytes(data)
        check((HERE / filename).read_bytes() == data, filename)
