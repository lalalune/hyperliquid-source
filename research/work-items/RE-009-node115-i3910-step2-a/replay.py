"""RE-009 #3910. Predict a point-task destructor from a fresh Rust object."""
import argparse
import collections
import json
import mmap
import os
import platform
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone
import build
from build import HERE, PRIOR, ROOT, WORK, sha

sys.path.insert(0, str(PRIOR.parent))
# The previous pair's small ELF reader, dynamic checks and LSDA decoder.
from verify import Elf, CIE, SLOT, PLT, DW, dynamic, record, comparison, sites, check
sys.path.insert(0, str(ROOT/'tools'))
from byte_progress import compare

BASE = '636f5ad4768ce4760ec783a4c3c56e9799c9eb8f'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PC, END = 0x2a978d0, 0x2a97be8
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
CS.detail = True


def instructions(buf, pc):
    ins = list(CS.disasm(buf, pc))
    check(ins and ins[-1].address + ins[-1].size == pc+len(buf), 'instruction bounds')
    return {x.address-pc: x for x in ins}


def index(t):
    hdr = t.get('.eh_frame_hdr')
    base = t.sec['.eh_frame_hdr'][0]
    check(hdr[:4] == bytes.fromhex('011b033b'), 'EH index format')
    count, = struct.unpack_from('<I', hdr, 8)
    result = {}
    for pos in range(12, 12+8*count, 8):
        start, frame = struct.unpack_from('<ii', hdr, pos)
        va, f = base+start, base+frame
        rel, size = struct.unpack('<iI', t.va('.eh_frame', f+8, 8))
        if f+8+rel == va:
            result[va] = (size, f, base+pos)
    check(len(result) == count, 'FDE start index')
    return result


def poll_cleanup(t, frames, r):
    # Decode this compiler's ULEB call-site table only. Inspect the two
    # entries converging on the Result drop, plus the earlier point call.
    base = r['start']
    raw = t.va('.text', base, frames[base][0])
    ops = {x.address: x for x in instructions(raw, base).values()}
    f = frames[base][1]
    addr = f+17+struct.unpack('<i', t.va('.eh_frame', f+17, 4))[0]
    table = bytes.fromhex(r['lsda_hex'])
    check(t.va('.gcc_except_table', addr, len(table)) == table and table[:2] == b'\xff\x9b', 'poll LSDA')
    pos = 2

    def number():
        nonlocal pos
        v = 0
        for shift in range(0, 35, 7):
            x = table[pos]
            pos += 1
            v |= (x & 127) << shift
            if x < 128:
                return v
        raise ValueError('invalid call-site field')

    number()
    check(number() == 1, 'call-site encoding')
    n = number()
    end = pos+n
    sites = []
    while pos < end:
        lo, length, pad, action = (number() for _ in range(4))
        sites.append((base+lo, base+lo+length, base+pad if pad else 0, action))
    check(pos == end, 'poll table extent')
    selected = []
    for site, landing, tag in [(0x2b2c078, 0x2b2c37e, 5), (0x2b2c1a7, 0x2b2c348, 5),
                               (0x2b2c1d9, 0x2b2c311, 5), (0x2b2c368, 0x2b2c372, 1)]:
        call = ops[site]
        row, = [s for s in sites if s[0] <= site+call.size-1 < s[1]]
        check(call.mnemonic == 'call' and row[2:] == (landing, tag), 'poll landing pad')
        selected.append([hex(site), call.bytes.hex(), *map(hex, row)])
    check(ops[0x2b2c314].mnemonic == 'jmp' and ops[0x2b2c314].operands[0].imm == 0x2b2c360,
          'join cleanup')
    check(ops[0x2b2c35a].address+ops[0x2b2c35a].size == 0x2b2c360 and
          ops[0x2b2c360].mnemonic == 'lea' and ops[0x2b2c360].op_str == 'rdi, [rsp + 0x90]',
          'result address')
    return dict(lsda=hex(addr), selected=selected,
                landing_code=t.va('.text', 0x2b2c311, 0x2b2c378-0x2b2c311).hex())


def callers(t, frames):
    poll = json.loads(build.POLL.read_text(encoding="utf-8"))
    r, = poll['records']
    check(poll['target_sha256'] == SHA and r['start'] == 0x2b2be60, 'poll source')
    edge, = [e for e in r['relocations'] if e['offset'] == 0x509]
    check(edge['kind'] == 4 and edge['addend'] == -4 and 'ReaderError' in edge['symbol']
          and 'Result$LT$node115_archive_block..EvmArchiveBlock' in edge['symbol'], 'poll RELA')
    rows = []
    for addr, site, size in [(r['start'], 0x2b2c368, 1681), (0x2ab3c40, 0x2ab3cf2, 236),
                             (0x2b16f30, 0x2b16ff1, 375)]:
        check(frames[addr][0] == size, 'caller FDE')
        raw = t.va('.text', addr, size)
        if addr == r['start']:
            check(sha(raw) == r['target_sha256'], 'poll body')
        ins = instructions(raw, addr)[site-addr]
        check(ins.mnemonic in ('call', 'jmp') and ins.operands[0].type == capstone.CS_OP_IMM
              and ins.operands[0].imm == PC, 'actual edge')
        rows.append([hex(addr), hex(site), ins.bytes.hex(), ins.mnemonic, hex(PC)])
    return dict(edges=rows, poll_symbol=edge['symbol'], cleanup=poll_cleanup(t, frames, r))


def fields(obj, label):
    section = '.text.' + label
    raw = obj.get(section)
    obj.function(label, len(raw))
    refs = list(obj.rels(section))
    occupied = set()
    for p, kind, name, add in refs:
        check(kind in (4, 9) and add == -4 and raw[p:p+4] == bytes(4), 'RELA field')
        occupied.update(range(p, p+4))
    check(len(occupied) == len(refs)*4, 'overlap')
    return raw, refs, occupied


def choose_helpers(t, frames, syms, refs):
    # This routine never reads the Result window. Restrict candidates by
    # actual FDE range, then compare the entire compiler template outside RELA.
    choices, helpers, notes = {}, {}, {}
    for _, _, name, _ in refs:
        label = name.removeprefix('.text.')
        if label in helpers or label not in syms:
            continue
        raw, rels, mask = fields(syms[label], label)
        helpers[label] = rels
        fixed = [i for i in range(len(raw)) if i not in mask]
        matches = []
        for va, (n, f, _) in frames.items():
            if n != len(raw) or (va < END and PC < va+n):
                continue
            candidate = t.va('.text', va, n)
            if all(raw[i] == candidate[i] for i in fixed):
                matches.append(va)
        matches.sort(key=lambda a: abs(a-PC))
        check(matches and (len(matches) == 1 or abs(matches[0]-PC) < abs(matches[1]-PC)), label)
        choices[label] = matches[0]
        notes[label] = dict(length=len(raw), raw=raw.hex(), rela=rels, fixed=len(fixed),
                            candidates=list(map(hex, matches)))
    check(len(helpers) == 8, 'direct helper count')
    # The only 173-byte system vector match also calls the same Receipt
    # symbol twice. This identity is stronger than proximity for the leaf.
    system, = [k for k in helpers if notes[k]['length'] == 173]
    receipt, = [k for k in helpers if '..receipts..Receipt$GT$17' in k and 'Vec$LT$' not in k]
    check(len(notes[system]['candidates']) == 1, 'unique system vector')
    links = []
    for label, rels in helpers.items():
        for p, kind, sym, add in rels:
            other = sym.removeprefix('.text.')
            if other not in helpers:
                continue
            site = choices[label] + p
            check(kind == 4 and t.va('.text', site-1, 1) == b'\xe8', 'child call')
            dest = site - add + struct.unpack('<i', t.va('.text', site, 4))[0]
            links.append((label, p, other, dest))
    pair = [v for k, p, other, v in links if k == system and other == receipt]
    check(len(pair) == 2 and pair[0] == pair[1] and hex(pair[0]) in notes[receipt]['candidates'],
          'receipt bindings')
    choices[receipt] = pair[0]
    check(len(links) == 9 and all(v == choices[k] for _, _, k, v in links), 'cross-helper bindings')
    for k, v in choices.items():
        info = notes[k]
        target = t.va('.text', v, info['length'])
        info.update(chosen=hex(v), fde=hex(frames[v][1]), target_sha256=sha(target),
                    raw_equal=sum(a == b for a, b in zip(bytes.fromhex(info['raw']), target)))
    return choices, dict(templates=notes, cross_checks=links)


def unwind(t, obj, label, frames, ins):
    n, fde, hdr = frames[PC]
    check((n, fde, hdr) == (END-PC, 0x1170ffc, 0xbe4594), 'target FDE')
    exc = 0x256938
    table = '.gcc_except_table.' + label
    eh = obj.get('.eh_frame')
    rels = list(obj.rels('.eh_frame'))
    f, = [p-8 for p, _, sym, _ in rels if sym == '.text.'+label]
    c = f+4-struct.unpack_from('<I', eh, f+4)[0]
    cf, ff = record(eh, c), record(eh, f)
    selected = [r for r in rels if c <= r[0] < c+len(cf) or f <= r[0] < f+len(ff)]
    check(selected == [(c+19, 2, DW, 0), (f+8, 2, '.text.'+label, 0), (f+17, 2, table, 0)],
          'frame relocations')
    check(list(obj.rels('.data.'+DW)) == [(0, 1, 'rust_eh_personality', 0)], 'personality')
    check(ff[12:17] == struct.pack('<IB', n, 4) and '.rela'+table not in obj.names, 'FDE augmentation')
    cie = comparison(CIE, cf, t.va('.eh_frame', CIE, len(cf)), {19: SLOT-CIE-19})
    frame = comparison(fde, ff, t.va('.eh_frame', fde, len(ff)),
                       {4: fde+4-CIE, 8: PC-fde-8, 17: exc-fde-17})
    lsda = obj.get(table)
    rows = sites(lsda, n, ins)
    ls = comparison(exc, lsda, t.va('.gcc_except_table', exc, len(lsda)), {})
    check(lsda != t.va('.gcc_except_table', exc+1, len(lsda)), 'LSDA shift')
    return dict(header=hex(hdr), fde=frame, cie=cie, lsda=ls, sites=rows, rela=selected)


def analyze(t, out, frames):
    objects = [Elf(p.read_bytes(), 1) for p in sorted(out.glob('point_result.point_result.*rcgu.o'))]
    syms = {}
    for obj in objects:
        for s in obj.names:
            if s.startswith('.text.'):
                syms[s[6:]] = obj
    label, = [k for k in syms if 'Result$LT$point_result..rows..BlockAndReceipts$C$point_result..ReaderError' in k]
    obj = syms[label]
    raw, refs, mask = fields(obj, label)
    check(len(raw) == END-PC and len(mask) == 96, 'full compiler body')
    choices, helpers = choose_helpers(t, frames, syms, refs)
    runtime = dynamic(t)
    ins = instructions(raw, PC)
    frames_out = unwind(t, obj, label, frames, ins)
    placed = bytearray(raw)
    bindings = []
    for p, kind, name, add in refs:
        label_key = name.removeprefix('.text.')
        if name == '_rjem_sdallocx':
            dest = 0x64df4a0
        elif name.endswith('16panic_in_cleanup'):
            dest = 0x64df4c0
        elif name == '_Unwind_Resume':
            dest = PLT
        else:
            dest = choices[label_key]
        indirect = dest in (0x64df4a0, 0x64df4c0)
        op = ins[p-(2 if indirect else 1)]
        check(kind == (9 if indirect else 4) and op.mnemonic in ('call', 'jmp')
              and op.address+op.size == PC+p+4, 'instruction field')
        check((op.disp_size == 4 and 'rip' in op.op_str) if indirect else op.imm_size == 4,
              'operand encoding')
        val = dest + add - (PC+p)
        struct.pack_into('<i', placed, p, val)
        bindings.append(dict(offset=p, kind=kind, symbol=name, addend=add, destination=hex(dest),
                             value=val, site=hex(op.address), opcode=op.mnemonic))
    actual = t.va('.text', PC, END-PC)
    result = compare(raw, actual, bindings)
    check(result['relocation_qualified'] and placed == actual, 'placed code')
    check({p for p, i in ins.items() if i.mnemonic == 'call'} -
          {int(b['site'], 16)-PC for b in bindings} == {0x55}, 'header callback')
    check({p for _, _, p, a in frames_out['sites'] if a == 1} ==
          {int(b['site'], 16)-PC for b in bindings if b['destination'] == '0x64df4c0'}, 'panic pads')
    for j in range(len(bindings)):
        partial = bindings[:j]+bindings[j+1:]
        check(not compare(raw, actual, partial)['relocation_qualified'], 'omitted RELA')
    for i in range(len(placed)):
        if i not in mask:
            corrupted = bytearray(actual)
            corrupted[i] ^= 1
            check(not compare(raw, corrupted, bindings)['relocation_qualified'], 'fixed-byte mutation')
        placed[i] ^= 1
        check(placed != actual, 'bit flip')
        placed[i] ^= 1
    for b in bindings:
        wrong = placed.copy()
        struct.pack_into('<i', wrong, b['offset'], b['value']+1)
        check(wrong != actual, 'operand shift')
    for d in [-1, 1]:
        check(t.va('.text', PC+d, len(placed)) != placed, 'shift')
    for cut in [raw[:-1], raw[1:]]:
        try:
            compare(cut, actual, bindings)
        except ValueError:
            continue
        raise ValueError('accepted truncated candidate')
    alt = next(h['candidates'][0] for h in helpers['templates'].values() if h['length'] == 239)
    wrong = placed.copy()
    for b in bindings:
        if b['destination'] == '0x2310540':
            struct.pack_into('<i', wrong, b['offset'], int(alt, 16)-PC-b['offset']-4)
    check(wrong != actual, 'nearest Receipt must fail')
    return dict(base=BASE, target_sha256=SHA, inputs=build.sources(), callers=callers(t, frames),
                start=PC, end=END, symbol=label, object_sha256=sha(obj.data), raw=raw.hex(),
                composed={name: sha((out/name).read_bytes()) for name in ['point.rs', 'jem_shim.rs', 'rethp.rs']},
                raw_sha256=sha(raw), relocations=bindings, comparison=result, placed=placed.hex(),
                target_hex=actual.hex(), target_body_sha256=sha(actual), helpers=helpers,
                runtime=runtime, unwind=frames_out, rejected_receipt=alt)


def candidate(data):
    p = HERE.relative_to(ROOT)
    body = bytes.fromhex(data['placed'])
    row = dict(id='node115-storage-point-result-drop-2a978d0', target='node115',
               component='storage', dependency='rust-core', start=PC, end=END,
               label='drop_in_place<Result<archive row layout, ReaderError>> on blocking point cleanup',
               target_body_sha256=data['target_body_sha256'],
               source_kind='rustc 1.95.0 sysroot drop glue, archive layout projection, placed RELA fields',
               boundary_basis='Full FDE, poll, stage and task output edges, STT_FUNC, CFI and LSDA',
               evidence=str(p/'records.json'),
               source=dict(path=str(p/'placed.bin'), encoding='binary', offset=0, length=len(body),
                           body_sha256=sha(body)))
    return dict(schema_version=1, windows=[row])


def audit():
    # Optional live view. No assumption of absence after this packet lands.
    path = ROOT/'research/byte-windows.json'
    registry = json.loads(path.read_bytes())
    check(registry['targets']['node115']['sha256'] == SHA, 'registry digest')
    watched = [(PC, END), (0x2b2be60, 0x2b2c4f1)]
    found = []
    for file in [path] + [ROOT/p for p in registry['shards']]:
        for w in json.loads(file.read_bytes())['windows']:
            if w['target'] != 'node115':
                continue
            start, end = [int(str(w[k]), 0) for k in ['start', 'end']]
            if any(start < b and end > a for a, b in watched):
                found.append([str(file.relative_to(ROOT)), w['id'], hex(start), hex(end)])
    print('Live registry, inline plus', len(registry['shards']), 'shards. Overlaps', found)


def json_bytes(value):
    return (json.dumps(value, indent=2, sort_keys=True)+'\n').encode()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--record', action='store_true')
    ap.add_argument('--audit', action='store_true')
    args = ap.parse_args()
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    print(HERE.name, 'RE-009 #3910', 'original base', BASE)
    print('Linux x86-64 node #115', SHA)
    print('Python', platform.python_version(), 'Capstone', capstone.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-Vv'], text=True).strip())
    if args.audit:
        audit()
    WORK.mkdir(parents=True, exist_ok=True)
    if not args.record:
        check(build.sources() == json.loads((HERE/'records.json').read_bytes())['inputs'], 'source pins')
    with (ROOT/'artifacts/node/115/hl-node').open('rb') as file, \
            mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ) as data:
        check(sha(data) == SHA, 'node SHA-256')
        t = Elf(data, 3)
        frames = index(t)
        print('Indexed FDEs with confirmed initial PC', len(frames))
        previous = None
        for run in (1, 2):
            with tempfile.TemporaryDirectory(dir=WORK) as tmp:
                out = Path(tmp)
                print('Offline serial build', run, 'one CPU, opt 3, checked, ThinLTO, 16 CGUs, inline threshold 260', flush=True)
                build.build(out)
                current = analyze(t, out, frames)
                print('Result STT_FUNC raw SHA-256', current['raw_sha256'])
                print('Caller sites', current['callers']['edges'])
                print('Poll pads', current['callers']['cleanup']['selected'])
                print('Raw', current['comparison']['raw_equal_bytes'], '/792, outside RELA',
                      current['comparison']['equal_non_relocation_bytes'], '/696, placed 792/792',
                      current['target_body_sha256'])
                print('Relocation kinds', sorted(collections.Counter(r['kind'] for r in current['relocations']).items()))
                for v in current['helpers']['templates'].values():
                    print('Helper', v['chosen'], v['length'], 'bytes, fixed', v['fixed'],
                          'matching FDEs', len(v['candidates']))
                for k in ['lsda', 'fde', 'cie']:
                    r = current['unwind'][k]
                    print(k, r['va'], 'raw', r['raw_equal'], 'placed', r['placed_equal'])
                print('Rejected 696 fixed-byte flips and all 24 single omitted RELA fields')
                print('Rejected 792 low-bit flips, 24 destination shifts, both shifts and cuts,',
                      'alternative Receipt', current['rejected_receipt'], 'and LSDA shift')
                if previous is not None:
                    check(previous == current, 'two-build repeatability')
                previous = current
                if run == 1:
                    print('Running separate synthetic Rust ownership tests', flush=True)
                    build.test(out)
                print('Scratch bytes before cleanup', sum(p.stat().st_size for p in out.rglob('*') if p.is_file()))
    files = {'records.json': json_bytes(current), 'placed.bin': bytes.fromhex(current['placed']),
             'candidate.json': json_bytes(candidate(current))}
    for name, buf in files.items():
        if args.record:
            (HERE/name).write_bytes(buf)
        check((HERE/name).read_bytes() == buf, name)
        print(name, sha(buf))
    print('PASS one rust-core candidate. Helpers and poll excluded.')


if __name__ == '__main__':
    main()
