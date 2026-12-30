#!/usr/bin/env python3
"""MIT. Rebuild three #115 fee FDEs and check a separate shared link. No ELF execution."""
import hashlib
import json
import os
from pathlib import Path
from struct import iter_unpack, pack, unpack_from
import subprocess
import sys
import tempfile

import capstone as cs

ROOT = Path(__file__).resolve().parents[3]
os.chdir(ROOT)
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / 'tools'))
from unwind_compare_115 import Image, Object, require, same_code, sections, uleb

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
WORK = Path('work/i3913-pair-b')
ITEMS = Path('research/work-items')
PROBE = ITEMS / 'RE-004-node115-stake-delta'
VOLUME = ITEMS / 'RE-004-node115-referral-volume'
REG = Path('research/byte-windows/fp-fees.json')
BEFORE = ITEMS / 'RE-004-node115-fees-unwind/results.tsv'
SLOTS = {0x3c154d0: 0x64e9638, 0x3c15810: 0x64e9640, 0x3c17390: 0x64e6da8}
CALLERS = {0x3c15ba0: 0x3c16675, 0x3c16680: 0x3c17390}
FLAGS = 'rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=on --crate-type=lib --crate-name=fees_probe --emit=obj -Ccodegen-units=2'.split()
sha = lambda b: hashlib.sha256(b).hexdigest()
load = lambda path: json.loads(Path(path).read_bytes())
u32 = lambda b, p: unpack_from('<I', b, p)[0]
s32 = lambda b, p: unpack_from('<i', b, p)[0]


def build(linker):
    with tempfile.TemporaryDirectory(dir=WORK.resolve()) as out:
        env = dict(os.environ, TMPDIR=out, CARGO_NET_OFFLINE='true', CARGO_BUILD_JOBS='1')
        subprocess.run(FLAGS + ['--out-dir', out, 'probe.rs'], cwd=PROBE, check=True,
                       env=env)
        objects = {p.name: p.read_bytes() for p in sorted(Path(out).glob('*.o'))}
        subprocess.run([linker, '-flavor', 'gnu', '--threads=1', '-shared', '--eh-frame-hdr',
                        '-o', 'fees.so', *objects], cwd=out, env=env, check=True)
        return objects, (Path(out) / 'fees.so').read_bytes()


def check_link(image, obj, idx, symbol, source, target):
    pc = image.symbols[symbol]
    frame = image.frame(pc)
    body, fields = obj.body(idx, 0, frame['range'])
    require(len(body) == len(obj.section(idx)) == frame['range']
            and same_code(body, fields, image.body(pc, len(body))), 'linked symbol extent/code')
    addr, cie = frame['fde'], frame['cie_va']
    sec = image.secs['.eh_frame']
    at = sec['offset'] + addr - sec['address']
    raw = image.data[at:at + 4 + u32(image.data, at)]
    expected = source[:4] + pack('<Ii', addr + 4 - cie, pc - (addr + 8)) + source[12:]
    require(frame['cie'] == obj.frame(idx, 0)['cie'] and raw == expected, 'LLD relocation check')
    return dict(pc=hex(pc), fde=hex(addr), cie=hex(cie), raw_hex=raw.hex(),
                differences_to_node=[i for i, (a, b) in enumerate(zip(raw, target)) if a != b])


def decode(body, va):
    ins = list(cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64).disasm(body, va))
    require(sum(i.size for i in ins) == len(body), 'incomplete disassembly')
    return ins


def frames(node):
    sec = {s['name']: s for s in sections(node)}

    def read(name, va=None, n=None):
        s = sec[name]
        delta = 0 if va is None else va - s['address']
        size = s['size'] if n is None else n
        require(0 <= delta < delta + size <= s['size'], 'section bounds')
        pos = s['offset'] + delta
        return node[pos:pos+size]

    base = sec['.eh_frame_hdr']['address']
    cie_va = sec['.eh_frame']['address']
    hdr = read('.eh_frame_hdr')
    require(hdr[:4] == bytes.fromhex('011b033b') and base + 4 + s32(hdr, 4) == cie_va
            and len(hdr) == 12 + 8 * u32(hdr, 8), 'header encoding or extent')
    found = {}
    for i, (pc, f) in enumerate(iter_unpack('<ii', hdr[12:])):
        va, addr = base + pc, base + f
        if va not in SLOTS and va not in CALLERS:
            continue
        raw = read('.eh_frame', addr, 4 + u32(read('.eh_frame', addr, 4), 0))
        require(va not in found and addr + 8 + s32(raw, 8) == va, 'FDE initial location')
        found[va] = (base + 12 + i * 8, addr, raw)
    return read, found, cie_va


def incoming(read, found):
    slots = {slot: va for va, slot in SLOTS.items()}
    rel = [(a, k, v) for a, k, v in iter_unpack('<QQq', read('.rela.dyn')) if a in slots]
    require(sorted(rel) == sorted((a, 8, v) for a, v in slots.items()), 'GOT RELATIVE')
    refs = {va: [] for va in SLOTS}
    for va, end in CALLERS.items():
        _, fde, raw = found[va]
        require(u32(raw, 12) == end - va, 'caller range')
        for ins in decode(read('.text', va, end - va), va):
            if ins.mnemonic == 'call' and ins.bytes[:2] == b'\xff\x15':
                slot = ins.address + 6 + s32(ins.bytes, 2)
                if slot in slots:
                    refs[slots[slot]].append([hex(va), hex(fde), hex(ins.address), ins.bytes.hex()])
    require([len(refs[v]) for v in SLOTS] == [2, 2, 5], 'incoming edges')
    return refs


def bind(obj, idx, row, prior, target):
    # Bind the actual unlinked function, including the prior candidate of the placed window.
    body = obj.section(idx)
    va = row['start']
    src = row.get('prior_candidate', row)['source']
    require(sha(target) == row['target_body_sha256'] == prior['target_body_sha256']
            and sha(body) == src['body_sha256'] == prior['source_body_sha256'], 'registry hashes')
    rels = obj.relocations(idx)
    linked = bytearray(body)
    fields = []
    for item in prior['relocations']:
        off, dest = item['offset'], int(item['target_va'], 16)
        kind, sym, add = rels[off]
        require((kind, add, item['width']) == (item['kind'], -4, 4)
                and u32(body, off) == 0, 'code RELA')
        linked[off:off+4] = pack('<i', dest + add - (va + off))
        fields.append([off, kind, sym, add, hex(dest)])
        if len(fields) == 2 and 'prior_candidate' in row:
            require(sha(linked) == row['source']['body_sha256'], 'wave2 placed body')
    require(len(fields) == len(rels) and linked == target, 'full function binding')
    return dict(registry=row['id'], target_sha256=sha(target), object_sha256=sha(body),
                raw_equal=sum(a == b for a, b in zip(body, target)), fields=fields)


def program(raw, ins):
    # zR CIE defines CFA = rsp+8 and RA = CFA-8. Decode only observed DW_CFA opcodes.
    pc, cfa, saved, pos = ins[0].address, 8, {}, 17
    states = {pc: (cfa, {})}
    while pos < len(raw):
        op = raw[pos]
        pos += 1
        if 64 <= op < 128:
            pc += op & 63
        elif op == 3:
            pc += unpack_from('<H', raw, pos)[0]
            pos += 2
        elif op == 14 or 128 <= op < 192:
            arg, pos = uleb(raw, pos, len(raw))
            if op == 14:
                cfa = arg
            else:
                saved[op & 63] = -8 * arg
        elif op >= 192:
            del saved[op & 63]
        else:
            require(op == 0, 'unhandled CFI')
        states[pc] = (cfa, saved.copy())
    require(states.keys() <= {i.address for i in ins}, 'CFI transition off instruction')
    # Recover the expected rule from the six pushes and fixed stack allocation.
    regs = {'rbp': 6, 'r15': 15, 'r14': 14, 'r13': 13, 'r12': 12, 'rbx': 3}
    pushes = [i for i in ins if i.mnemonic == 'push']
    alloc, = [i for i in ins if i.mnemonic == 'sub' and i.op_str.startswith('rsp, ')]
    require(len(pushes) == 6 and all(a.address + a.size == b.address
            for a, b in zip(pushes, pushes[1:] + [alloc])), 'stack prologue')
    slots = {regs[i.op_str]: -8 * (n + 2) for n, i in enumerate(pushes)}
    depth = 8 * (1 + len(pushes)) + int(alloc.op_str.split(', ')[1], 0)
    calls = []
    for i in ins:
        cfa, saved = states[max(p for p in states if p <= i.address)]
        if i.mnemonic == 'call':
            require(cfa == depth and saved == slots, 'call rules')
            calls.append([hex(i.address), i.bytes.hex(), cfa])
        if i.mnemonic == 'ret':
            require(cfa == 8, 'return CFA')
    return dict(prologue_va=hex(pushes[0].address),
                prologue_hex=''.join(i.bytes.hex() for i in pushes + [alloc]),
                saved_from_cfa={r: slots[n] for r, n in regs.items()}, calls=calls)


def replay(obj, funcs, read, found, cie_va):
    eh, = [i for i in range(len(obj.sh)) if obj.section_name(i) == '.eh_frame']
    data, rels = obj.section(eh), obj.relocations(eh)
    cie = data[:4+u32(data, 0)]
    require(cie == read('.eh_frame', cie_va, len(cie)) and
            cie[8:] == bytes.fromhex('017a5200017810011b0c070890010000'), 'shared zR CIE')
    require(all(at >= len(cie) for at in rels), 'CIE relocation')
    pos = found[min(funcs)][1]
    records = {}
    for va, idx in sorted(funcs.items()):
        # Object.frame checks record boundaries and unique PC32 binding to section+offset.
        frame = obj.frame(idx, 0)
        require(frame is not None and frame['cie'] == cie and frame['lsda'] is None, 'object FDE')
        field, = [at for at, rel in rels.items() if obj.place(rel) == (idx, 0)]
        off = field - 8
        source = data[off:off+4+u32(data, off)]
        kind, sym, add = rels[field]
        require((kind, add, obj.syms[sym][1:4]) == (2, 0, (3, idx, 0))
                and u32(source, 4) == off + 4 and u32(source, 8) == 0
                and u32(source, 12) == len(obj.section(idx)) and source[16] == 0
                and [a for a in rels if off <= a < off+len(source)] == [field], 'FDE RELA or range')
        header, fde, target = found[va]
        require(pos == fde and fde + 4 - u32(target, 4) == cie_va, 'layout or CIE edge')
        placed = source[:4] + pack('<Ii', pos + 4 - cie_va, va + add - (pos + 8)) + source[12:]
        require(placed == target, 'placed FDE mismatch')
        records[va] = dict(header_va=hex(header), header_hex=read('.eh_frame_hdr', header, 8).hex(),
                           va=hex(fde), size=len(source), object_offset=off,
                           rela_hex=pack('<QQq', field, sym << 32 | kind, add).hex(),
                           object_hex=source.hex(), target_hex=target.hex(), placed_hex=placed.hex(),
                           differences=[i for i, (a, b) in enumerate(zip(source, target)) if a != b])
        pos += len(source)
    return eh, cie, records


def controls(obj, eh, cie, records, args):
    # Mutate real object bytes in memory. Re-run symbol/RELA binding and comparison each time.
    def reject(at):
        changed = bytearray(obj.data)
        changed[at] ^= 1
        try:
            replay(Object(bytes(changed)), *args)
        except ValueError:
            return
        raise ValueError(f'control survived at {at:#x}')

    offsets = list(range(len(cie)))
    for rec in records.values():
        off = rec['object_offset']
        offsets.extend(range(off, off + rec['size']))
        rel = obj.rela[eh]
        raw = bytes.fromhex(rec['rela_hex'])
        at = obj.data.index(raw, rel[4], rel[4] + rel[5])
        for delta in (0, 8, 12, 16):  # relocation offset, kind, symbol, addend
            reject(at + delta)
    for off in offsets:
        reject(obj.sh[eh][4] + off)
    return dict(cie_and_fde_low_bit=len(offsets), rela_low_bit=4 * len(records))


def main():
    WORK.mkdir(parents=True, exist_ok=True)
    node = Path('artifacts/node/115/hl-node').read_bytes()
    require(sha(node) == SHA, 'expected Linux x86-64 node #115')
    print('RE-007-node115-i3913-pair-b #3913 fees #115', SHA)
    read, found, cie_va = frames(node)
    refs = incoming(read, found)
    compiler = subprocess.check_output(FLAGS[:2] + ['-vV'], text=True)
    require('59807616e1fa2540724bfbac14d7976d7e4a3860' in compiler, 'compiler')
    print(' '.join(FLAGS), '--out-dir <scratch> probe.rs (twice)')
    sysroot = subprocess.check_output(FLAGS[:2] + ['--print', 'sysroot'], text=True).strip()
    linker = Path(sysroot) / 'lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld'
    version = subprocess.check_output([linker, '-flavor', 'gnu', '--version'], text=True).strip()
    print(version, '--threads=1 -shared --eh-frame-hdr -o fees.so *.o (twice)')
    objects, shared = build(linker)
    require(len(objects) == 2 and (objects, shared) == build(linker), 'nonreproducible build')
    image = Image(shared)
    rows = load(REG)['windows']
    prior = load(PROBE / 'records.json')['functions'] + [load(VOLUME / 'matched.json')]
    (name, obj), = [(key, Object(blob)) for key, blob in objects.items()
                    if prior[0]['symbol'].encode() in blob]
    funcs, results = {}, {}
    for evidence in prior:
        va = evidence['start']
        row, = [r for r in rows if r['start'] == va and r['target'] == 'node115' and r['component'] == 'fees']
        symbol = evidence['symbol']
        (idx, off, size), = [(s, a, n) for names, s, a, n in obj.functions() if symbol in names]
        require(off == 0 and size == row['end'] - va == len(obj.section(idx))
                and obj.section_name(idx) == '.text.' + symbol, 'complete STT_FUNC')
        require(f'{va:x}\t{size}\tnot-bound\t' in BEFORE.read_text(encoding="utf-8").splitlines(), 'baseline row')
        target = read('.text', va, size)
        binding = bind(obj, idx, row, evidence, target)
        funcs[va] = idx
        results[hex(va)] = dict(symbol=symbol, section=idx, size=size, binding=binding,
                                got_slot=hex(SLOTS[va]), incoming=refs[va])
    require(funcs.keys() == SLOTS.keys(), 'fee scope')
    args = funcs, read, found, cie_va
    eh, cie, records = replay(obj, *args)
    print('Two identical builds, shared CIE', hex(cie_va), len(cie), 'raw equal')
    for va, rec in records.items():
        row = results[hex(va)]
        ins = decode(read('.text', va, row['size']), va)
        source = bytes.fromhex(rec['object_hex'])
        link = check_link(image, obj, funcs[va], row['symbol'], source, found[va][2])
        row.update(fde=rec, shared_link=link, **program(source, ins))
        print(hex(va), 'not-bound -> FDE', rec['va'], rec['size'], 'bytes, raw differences',
              rec['differences'], 'placed 0, xrefs', len(row['incoming']), 'calls', len(row['calls']))
    rejected = controls(obj, eh, cie, records, args)
    print('Rejected controls', rejected)
    inputs = [PROBE / 'probe.rs', PROBE / 'records.json', VOLUME / 'matched.json', BEFORE]
    inputs += [Path('src/node115-fees/src') / (f + '.rs') for f in ('volume_fold', 'stake_delta', 'referral_volume')]
    inputs += [Path('tools') / (f + '.py') for f in ('elf_index', 'fde_extents', 'unwind_compare_115')]
    # Bind the three selected records independently of unrelated shard additions.
    selected = {row['id']: sha(json.dumps(row, sort_keys=True, separators=(',', ':')).encode())
                for row in rows if row['start'] in funcs}
    require(len(selected) == len(funcs), 'selected fee records')
    report = dict(registry_rows=selected, target_sha256=SHA, rustc=compiler, flags=FLAGS, capstone=cs.__version__,
                  inputs={str(p): sha(p.read_bytes()) for p in inputs}, objects={k: sha(v) for k, v in objects.items()},
                  linker=version, shared_sha256=sha(shared), selected=name,
                  cie_va=hex(cie_va), cie_object_hex=cie.hex(),
                  cie_target_hex=read('.eh_frame', cie_va, len(cie)).hex(), functions=results,
                  rejected=rejected, fde_bytes=sum(r['size'] for r in records.values()),
                  fde_raw_differences=sum(len(r['differences']) for r in records.values()),
                  fde_placed_differences=0)
    out = WORK / 'records.json'
    out.write_text(json.dumps(report, indent=2) + '\n', encoding="utf-8")
    print('PASS', out, sha(out.read_bytes()))


if __name__ == '__main__':
    main()
