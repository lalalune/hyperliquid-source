#!/usr/bin/env python3
"""RE-011 #3918 pair B. Rebuild the DbAndMap clone's unwind data, static only."""
import hashlib
import json
import mmap
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from unwind_compare_115 import Object, sections, require, parse_lsda, FIELDS

PRIOR = Path('research/work-items/RE-011-node115-evm-db-pair-clone')
TARGET = Path('artifacts/node/115/hl-node')
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PC, END, PERSONALITY = 0x518d140, 0x518d271, 0x5cad7b0
SCRATCH = ROOT / 'work/i3918-pair-b'
FLAGS = ['--edition=2021', '-Copt-level=3', '-Coverflow-checks=yes', '-Csymbol-mangling-version=v0']
DB = ['--crate-name=db', '--crate-type=rlib', '-Ccodegen-units=1', 'db.rs', '-o', 'libdb.rlib']
MAIN = ['--crate-name=evm_db_pair_clone', '--extern', 'db=libdb.rlib', '--emit=obj', 'main.rs']
THIN = ['-Ccodegen-units=16', '-Clto=thin']
RUST = ['rustc', '+1.95.0']
sha = lambda b: hashlib.sha256(b).hexdigest()
i32 = lambda v: struct.pack('<i', v)
read32 = lambda b, p: struct.unpack_from('<i', b, p)[0]


def build(thin=True):
    with tempfile.TemporaryDirectory(dir=SCRATCH) as name:
        d = Path(name)
        main = (PRIOR / 'harness/src/main.rs').read_text()
        allocator = 'use tikv_jemallocator::Jemalloc;\n\n#[global_allocator]\nstatic GLOBAL: Jemalloc = Jemalloc;\n'
        require(main.count(allocator) == 1, 'allocator declaration')
        (d / 'main.rs').write_text(main.replace(allocator, ''))
        (d / 'db.rs').write_bytes((PRIOR / 'harness/db/src/lib.rs').read_bytes())
        for args in (DB, MAIN + (THIN if thin else ['-Ccodegen-units=1'])):
            subprocess.run(RUST + FLAGS + args, cwd=d, check=True)
        [(obj, sym, ix, off, size)] = [
            (o, names[0], i, at, n) for p in d.glob('*.o')
            for o in [Object(p.read_bytes())] for names, i, at, n in o.functions()
            if '8DbAndMap' in names[0] and names[0].endswith('5Clone5clone')]
        require(off == 0 and len(obj.section(ix)) == size, 'complete function section')
        return obj, sym, ix, sha((d / 'main.rs').read_bytes())


def window(shard, pc, text):
    rows = json.loads(Path('research/byte-windows', shard + '.json').read_bytes())['windows']
    [row] = [r for r in rows if r['start'] == pc]
    src = row['source']
    with open(src['path'], 'rb') as f:
        f.seek(src['offset'])
        obj = f.read(row['end'] - pc)
    require(row['target'] == 'node115' and sha(obj) == src['body_sha256'] and
            sha(text(pc, len(obj))) == row['target_body_sha256'], 'registry binding')
    return row, obj


def hits(buf, key):
    at = buf.find(key)
    while at != -1:
        yield at
        at = buf.find(key, at + 1)


def match(label, raw, placed, actual):
    require(placed == actual and len(raw) == len(actual), label)
    diff = [i for i, (x, y) in enumerate(zip(raw, actual)) if x != y]
    return dict(object_hex=raw.hex(), target_hex=actual.hex(), placed_hex=placed.hex(),
                raw_diff_offsets=diff, raw_equal=len(raw)-len(diff), placed_equal=len(actual))


def verify(node, o, sym, ix):
    secs = {s['name']: s for s in sections(node)}

    def get(sec, va=None, size=None):
        s = secs[sec]
        delta = 0 if va is None else va - s['address']
        n = s['size'] if size is None else size
        require(0 <= delta <= s['size'] - n and s['type'] != 8, sec)
        pos = s['offset'] + delta
        return node[pos:pos+n]

    def text(va, n):
        return get('.text', va, n)

    row, old = window('fp-evm', PC, text)
    std, std_body = window('dep-rust-std', PERSONALITY, text)
    require(std_body == text(PERSONALITY, len(std_body)) and 'rust_eh_personality' in std['label'],
            'personality code')
    raw, body = o.section(ix), text(PC, END-PC)
    require(row['end'] == END and row['component'] == 'evm' and not row.get('dependency')
            and old == raw, 'registered clone')
    require(row['relocations'] == dict(path=str(PRIOR/'census.json'), pointer=['windows', 0, 'relocations']),
            'registry relocation source')
    [prior] = json.loads((PRIOR / 'census.json').read_bytes())['windows']
    rels = o.relocations(ix)
    require(prior['relocations'] == [dict(offset=j, type=k, addend=a)
            for j, (k, _, a) in sorted(rels.items())], 'object text relocations')
    mask = {j+d for j in rels for d in range(4)}
    require(len(mask) == 36 and all(x == y or j in mask for j, (x, y) in
            enumerate(zip(raw, body))), 'code outside RELA')

    frame = o.frame(ix, 0)
    eh, pos, end, (cie, _), cpos = o._sites[ix, 0]
    fde = o.section(eh)[pos:end]
    er = o.relocations(eh)
    require(frame['range'] == len(body) and frame['personality'] == 'rust_eh_personality'
            and fde[16] == 4 and o.place(er[pos+8]) == (ix, 0), 'object FDE')
    require({j for j in er if pos <= j < end or cpos <= j < cpos+len(cie)}
            == {pos+8, pos+17, cpos+19}, 'unexpected frame relocation')
    table, add = o.place(er[pos+17])
    slot_ix, slot_add = o.place(er[cpos+19])
    require(add == slot_add == 0 and o.section_name(table) == '.gcc_except_table.' + sym
            and not o.relocations(table), 'LSDA owner')
    [(at, (kind, ref, delta))] = o.relocations(slot_ix).items()
    require((at, kind, delta, o.symbol(ref)) == (0, 1, 0, 'rust_eh_personality')
            and o.section(slot_ix) == bytes(8), 'object personality slot')
    lsda = o.section(table)
    require(len(lsda) == 44 and len(frame['lsda']) == 41 and lsda == frame['lsda'] + bytes(3),
            'logical LSDA and physical padding')

    # Locate the inputs without consulting the target FDE operands.
    hdr = get('.eh_frame_hdr')
    base = secs['.eh_frame_hdr']['address']
    ehbase = secs['.eh_frame']['address']
    require(hdr[:4] == bytes.fromhex('011b033b') and base+4+read32(hdr, 4) == ehbase
            and len(hdr) == 12+8*read32(hdr, 8), 'header encoding')
    [h] = [j for j in hits(hdr, i32(PC-base)) if j >= 12 and (j-12) % 8 == 0]
    fva = base + read32(hdr, h+4)
    matches = list(hits(get('.gcc_except_table'), lsda))
    require(len(matches) == 1, 'unique LSDA')
    [lpos] = matches
    lva = secs['.gcc_except_table']['address'] + lpos
    dyn = get('.rela.dyn')
    slots = [s for s, info, a in struct.iter_unpack('<QQq', dyn) if info == 8 and a == PERSONALITY]
    require(len(slots) == 1, 'unique personality relocation')
    [slot] = slots
    require(get('.data', slot, 8) == o.section(slot_ix), 'on-disk slot')
    frames = get('.eh_frame')
    options = {ehbase+j: ehbase+j+19+read32(frames, j+19) for j in hits(frames, cie[:19])
               if frames[j+23:j+len(cie)] == cie[23:]}
    [cva] = [v for v, s in options.items() if s == slot]
    [other] = [v for v in options if v != cva]
    linked_cie = cie[:19] + i32(slot-cva-19) + cie[23:]
    linked = (fde[:4] + i32(fva+4-cva) + i32(PC-fva-8) + fde[12:17]
              + i32(lva-fva-17) + fde[21:])
    wanted = get('.eh_frame', fva, len(fde))
    next_fde = fva + len(fde)
    neighbor = get('.eh_frame', next_fde, 21)
    require(base+read32(hdr, h+32) == next_fde+8+read32(neighbor, 8) == 0x518d7c0
            and base+read32(hdr, h+36) == next_fde and neighbor[16] == 4
            and next_fde+17+read32(neighbor, 17) == lva+len(lsda),
            'next physical FDE and LSDA extent')
    records = dict(fde=match('FDE', fde, linked, wanted),
                   cie=match('CIE', cie, linked_cie, get('.eh_frame', cva, len(cie))),
                   lsda=match('LSDA', lsda, lsda, get('.gcc_except_table', lva, len(lsda))))

    # Associate each protected call with the landing instruction and its actual callee.
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    insns = list(md.disasm(body, PC))
    require(sum(i.size for i in insns) == len(body), 'instruction coverage')
    boundaries = {i.address-PC for i in insns} | {len(body)}
    dynstr, dynsym = get('.dynstr'), get('.dynsym')
    dynamic = {}

    def binding(addr, expected, sec='.rela.dyn'):
        data = dyn if sec == '.rela.dyn' else get(sec)
        [j] = [j for j in hits(data, struct.pack('<Q', addr)) if j % 24 == 0]
        _, info, a = struct.unpack_from('<QQq', data, j)
        if info == 8:
            name = hex(a)
        else:
            k = read32(dynsym, (info >> 32)*24)
            name = dynstr[k:dynstr.index(b'\0', k)].decode()
        require(name == expected and (info & 0xffffffff) ==
                {'__gxx_personality_v0': 1, 'memcpy': 6, '_Unwind_Resume': 7}.get(name, 8),
                'dynamic binding')
        dynamic[hex(addr)] = dict(section=sec, va=hex(secs[sec]['address']+j),
                                  raw=data[j:j+24].hex(), resolves_to=name)

    binding(slot, hex(PERSONALITY))
    binding(options[other], '__gxx_personality_v0')
    plt = get('.plt', 0x63f0a50, 6)
    require(plt[:2] == b'\xff\x25', 'PLT jump')
    binding(0x63f0a56+read32(plt, 2), '_Unwind_Resume', '.rela.plt')
    for got, callee in [(0x64e95a0, '0x3915d30'), (0x64df508, 'memcpy'),
                        (0x64df830, '0x1680c10'), (0x64df4c0, '0x1680cab')]:
        binding(got, callee)
    edges = []
    for i in insns:
        if i.mnemonic not in ('call', 'lea') or not (i.imm_size == 4 or i.disp_size == 4):
            continue
        if i.imm_size != 4 and i.operands[-1].mem.base != capstone.x86.X86_REG_RIP:
            continue
        j = i.address + i.size - PC - 4
        k, s, a = rels[j]
        require(a == -4 and k == (2 if i.mnemonic == 'lea' else 4 if i.imm_size else 9),
                'instruction field')
        edges.append(dict(va=hex(i.address), raw=i.bytes.hex(), asm=i.mnemonic+' '+i.op_str,
                          offset=j, kind=k, symbol=o.symbol(s), addend=a,
                          destination=hex(PC+j+4+read32(body, j))))
    require([e['offset'] for e in edges] == sorted(rels) and
            [int(e['destination'], 16) for e in edges] == [
                0x64e95a0, 0x5228f80, 0x5832030, 0x64df508, 0x64a3eb8, 0x64df830,
                0x51c3190, 0x63f0a50, 0x64df4c0], 'clone xrefs')
    caller = text(0x55ed094, 5)
    require(caller[0] == 0xe8 and 0x55ed099 + read32(caller, 1) == PC, 'caller')
    actual = get('.gcc_except_table', lva, len(lsda))
    sites = parse_lsda(actual, 0, len(actual), lambda *_: None)
    require(sites['sites'] == frame['sites'] and sites['filters'] == {1: (-1,)}
            and len(sites['sites']) == 6
            and all({a, a+n, pad} <= boundaries for a, n, pad, _ in frame['sites']),
            'LSDA boundaries')
    pads = []
    for e in edges:
        if e['asm'].startswith('call '):
            ip = int(e['va'], 16) - PC
            [(pad, action)] = [(p, act) for a, n, p, act in sites['sites'] if a <= ip < a+n]
            pads.append((pad, action))
            e.update(landing=hex(PC+pad) if pad else None, action=action)
    require(pads == [(0, 0), (278, 0), (278, 0), (0, 0), (278, 0), (299, 1),
                     (0, 0), (0, 0)], 'cleanup routing')
    require(body[31:36] == body[281:286] == bytes.fromhex('488d7c2438'), 'same stack slot')
    for key, va, off in [('fde', fva, pos), ('cie', cva, cpos), ('lsda', lva, 0)]:
        records[key].update(va=hex(va), file_offset=hex(va), object_offset=hex(off))
    require(all(secs[s]['offset'] == secs[s]['address'] for s in
                ('.gcc_except_table', '.eh_frame', '.eh_frame_hdr')), 'metadata VA mapping')
    fixups = []
    for j in [cpos+19, pos+8, pos+17]:
        k, s, a = er[j]
        require(k == 2 and a == 0, 'PC32 addend')
        fixups.append(dict(section_offset=hex(j), symbol=o.symbol(s),
                           rela=struct.pack('<QQq', j, s << 32 | k, a).hex()))
    return dict(records=records, header=dict(va=hex(base+h), raw=hdr[h:h+8].hex()),
                object_pc32=fixups, object_slot_rela=struct.pack('<QQq', 0, ref << 32 | 1, 0).hex(),
                personality=std['id'], cie_slots={hex(v):hex(s) for v,s in options.items()},
                dynamic=dynamic, lsda_sites=sites['sites'], filters=sites['filters'],
                logical_lsda_bytes=len(sites['raw']), frame_digest=sha(repr([frame[f] for f in FIELDS]).encode())[:16],
                caller_55ed094=caller.hex(), resume_plt=plt.hex(), xrefs=edges,
                next_fde_header=neighbor.hex(), next_index=hdr[h+32:h+40].hex(),
                clone_destination=body[31:42].hex(), cleanup=body[278:].hex(),
                text=dict(id=row['id'], symbol=sym, va=hex(PC), end=hex(END), object_sha256=sha(raw),
                          target_sha256=sha(body), raw_equal=sum(a==b for a,b in zip(raw,body)),
                          outside_rela_equal=len(raw)-len(mask)))


def main():
    os.chdir(ROOT)
    SCRATCH.mkdir(exist_ok=True, parents=True)
    os.environ.update(TMPDIR=str(SCRATCH), CARGO_BUILD_JOBS='1')
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    version = subprocess.check_output(RUST + ['-vV'], text=True)
    require('release: 1.95.0' in version and 'host: x86_64-unknown-linux-gnu' in version, 'rustc')
    with TARGET.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as node:
        require(sha(node) == SHA, 'node digest')
        o, sym, ix, source = build()
        second, *_ = build()
        require(o.data == second.data, 'two-build reproducibility')
        result = verify(node, o, sym, ix)
        # Rerun placement and comparison against private mutations after authentication.
        neg = {}
        def reject(label, changed, obj, error):
            try:
                verify(changed, obj, sym, ix)
            except ValueError as exc:
                require(str(exc) == error, label + ': unexpected rejection ' + str(exc))
                neg[label] = str(exc)
            else:
                raise ValueError('control passed: ' + label)
        with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_COPY) as copy:
            for label, va, replacement, reason in [
                    ('C++ CIE', 0x1327ce4, i32(0x1327ce4-0x13d7108), 'FDE'),
                    ('PC +1', 0x1327ce8, i32(PC+1-0x1327ce8), 'FDE'),
                    ('short range', 0x1327cec, i32(304), 'FDE'),
                    ('neighbor LSDA', 0x1327cf1, i32(0x392bcc-0x1327cf1), 'FDE'),
                    ('CFA offset', 0x1327cf7, b'\x18', 'FDE'),
                    ('map to nested pad', 0x392bab, b'\xab', 'unique LSDA'),
                    ('change action', 0x392bbe, b'\x00', 'unique LSDA'),
                    ('alter LSDA padding', 0x392bcb, b'\x01', 'unique LSDA'),
                    ('wrong personality', 0x15f7a8, b'\xb1', 'unique personality relocation')]:
                require(copy[va:va+len(replacement)] != replacement, 'ineffective mutation')
                copy[va:va+len(replacement)] = replacement
                reject(label, copy, o, reason)
                copy[va:va+len(replacement)] = node[va:va+len(replacement)]
        # Change the object's R_X86_64_64 addend without touching the nominated function.
        [slot_ix] = [i for i in o.rela if o.section_name(i) == '.data.DW.ref.rust_eh_personality']
        damaged = bytearray(o.data)
        damaged[o.rela[slot_ix][4]+16] ^= 1
        reject('object DW.ref addend', node, Object(bytes(damaged)), 'object personality slot')
        single, _, index, _ = build(False)
        size = len(single.section(index))
        require(size != END-PC, 'single CGU unexpectedly matches extent')
        neg['single CGU without ThinLTO'] = dict(bytes=size, sha256=sha(single.section(index)))
        inputs = [PRIOR / path for path in ('harness/db/src/lib.rs', 'harness/src/main.rs',
                  'harness/Cargo.lock', 'census.json', 'bodies.bin')]
        inputs.extend(Path('tools', file+'.py') for file in
                      ('unwind_compare_115', 'elf_index', 'fde_extents'))
        result.update(work_item=HERE.name, target_sha256=SHA,
                      inputs={str(p):sha(p.read_bytes()) for p in inputs}, rustc=version,
                      build_commands=[' '.join(RUST+FLAGS+args) for args in
                                      (DB, MAIN+THIN, MAIN+['-Ccodegen-units=1'])],
                      thin_object_sha256=[sha(o.data), sha(second.data)],
                      filtered_source_sha256=source, rejected=neg)
        return result


if __name__ == '__main__':
    result = main()
    report = json.dumps(result, indent=2, sort_keys=True)+'\n'
    if sys.argv[1:] == ['--emit']:
        sys.stdout.write(report)
    else:
        require(len(sys.argv) == 1 and report == (HERE/'records.json').read_text(), 'records drift')
        print(HERE.name, SHA)
        print('capstone', capstone.__version__, 'rustc', result['rustc'].splitlines()[0])
        print('two identical ThinLTO objects', result['thin_object_sha256'][0])
        print('0x518d140..0x518d271', result['text']['raw_equal'], 'raw,',
              result['text']['outside_rela_equal'], 'fixed, 9/9 xrefs checked')
        for key, item in result['records'].items():
            print(key, item['va'], item['raw_equal'], 'raw,', item['placed_equal'], 'equal after placement')
        print('6 LSDA rows, 8 call routes, frame digest', result['frame_digest'])
        for label, rejection in result['rejected'].items():
            print('REJECT', label, rejection)
        print('PASS records.json')
