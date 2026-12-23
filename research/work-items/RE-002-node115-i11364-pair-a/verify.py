"""RE-002 #11364. Compare wave6 ThinLTO objects to the authenticated node. No linking."""
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as uc

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
OUT = ROOT / 'work/i11364-pair-a/build/x86_64-unknown-linux-gnu/release/deps'
LOCAL, REMOTE, ARC = 0x5a4e770, 0x2c9b1b0, 0x5a8e7c0
SLOT, FREE = 0x64e4cb8, 0x64df4a0
CALLS = {LOCAL: (0x5a444e0, 0x5a44528), REMOTE: (0x2cedf60, 0x2cee0ce)}
CLEANUP = {LOCAL: 0x5a4fc50, REMOTE: 0x2c9cbf0}
check = uc.require


def sha(data):
    return hashlib.sha256(data).hexdigest()


def target(image, va):
    frame = image.frame(va)
    body = image.body(va, frame['range'])
    shard = 'dep-rust-alloc-01' if va == ARC else 'fp-node-runtime'
    registry = json.loads((ROOT / f'research/byte-windows/{shard}.json').read_bytes())
    row, = [r for r in registry['windows'] if r['start'] == va]
    check(row['target'] == 'node115' and row['end'] == va + len(body)
          and row['target_body_sha256'] == sha(body), 'registry interval/hash')
    result = dict(registry=row['id'], text=body.hex(), sites=frame['sites'], types=frame['types'],
                  lsda_va=frame['lsda_va'], lsda=frame['lsda'], personality=frame['personality'])
    for field, addr in [('cie', frame['cie_va']), ('fde', frame['fde'])]:
        result[field + '_va'] = hex(addr)
        result[field] = image._record_bytes(addr).hex()
    if va in CALLS:
        start, site = CALLS[va]
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        code = image.body(start, image.frame(start)['range'])
        ins, = [i for i in md.disasm(code, start) if i.address == site]
        check(ins.mnemonic == 'call' and int(ins.op_str, 16) == va, 'incoming direct call')
        result['incoming'] = [hex(start), hex(site), bytes(ins.bytes).hex()]
        check(image.cies[frame['cie_va']]['personality_slot'] == 0x64efa28, 'personality slot')
    return result


def symbol(obj, fragment):
    match, = [(n, s, size) for names, s, off, size in obj.functions()
              for n in names if fragment in n and off == 0]
    return match


def ir(path, name, local):
    bc = path.with_suffix('.thin-lto-after-pm.bc')
    lines = subprocess.check_output(['llvm-dis', bc, '-o', '-'], text=True).splitlines()
    decl, = [l for l in lines if name in l and l.startswith(('define ', 'declare '))]
    group = re.search(r'#\d+', decl)[0]
    attrs, = [l for l in lines if l.startswith('attributes ' + group + ' = ')]
    check(decl.startswith('define ') == local and ('nounwind' in attrs) == local, 'Arc visibility')
    return [decl, attrs]


def compare(image, obj, va, arc_name, verdict='equal'):
    name, sec, n = symbol(obj, '9drop_slow' if va == ARC else '..Box376OrArc$')
    frame = obj.frame(sec, 0)
    ref = image.frame(va)
    check(n == frame['range'] == ref['range'], 'extent')
    check(uc.cause(frame, ref) == verdict, 'unwind')
    code = obj.section(sec)
    body = image.body(va, n)
    check(code != body, 'expected an unlinked body')
    rels = obj.relocations(sec)
    check(len(code) == n and uc.same_code(code, [(k, 4) for k in sorted(rels)], body), 'code')
    expected = {21: FREE, 51: FREE} if va == ARC else {
        34: SLOT, 61: FREE, 70: CLEANUP[va], 93: FREE, 120: FREE, 128: 0x63f0a50}
    check(rels.keys() == expected.keys(), 'relocation offsets')
    links = []
    for at, dest in expected.items():
        kind, idx, add = rels[at]
        label = obj.symbol(idx)
        check(kind == (9 if dest in (SLOT, FREE) else 4) and add == -4, 'relocation kind/addend')
        check(va + at + 4 + struct.unpack_from('<i', body, at)[0] == dest, 'destination')
        if dest == SLOT:
            check(label == arc_name, 'Arc binding')
        elif dest == FREE:
            check(label == '_rjem_sdallocx', 'deallocator')
        elif at == 70:
            check(('release_352' if va == LOCAL else 'UnwindDrop352') in label, 'cleanup boundary')
        else:
            check(label == '_Unwind_Resume', 'resume')
        links.append([at, kind, label, add, hex(dest)])
    i, pos, end, (cie, _), base = obj._sites[sec, 0]
    refs = obj.relocations(i)
    unwind_links = [[at, k, obj.symbol(s), add] for at, (k, s, add) in refs.items()
                    if base <= at < base + len(cie) or pos <= at < end]
    check([r[0] for r in unwind_links] == ([pos + 8] if va == ARC else
          [base + 19, pos + 8, pos + 17]) and all(r[1] == 2 and not r[3] for r in unwind_links),
          'unwind relocations')
    if va != ARC:
        slot, address = obj.place(refs[base + 19])
        (place, (kind, sym, add)), = obj.relocations(slot).items()
        check(address == place == add == 0 and kind == 1 and obj.symbol(sym) == 'rust_eh_personality',
              'personality reference')
        table, off = obj.place(refs[pos + 17])
        check(off == 0 and obj.section(table) == frame['lsda'] and not obj.relocations(table),
              'complete LSDA')
    return dict(symbol=name, section=sec, text=code.hex(), links=links, cie_offset=base,
                cie=cie.hex(), fde_offset=pos, fde=obj.section(i)[pos:end].hex(),
                eh_links=unwind_links, lsda=frame['lsda'], sites=frame['sites'], types=frame['types'],
                personality=frame['personality'], literal=n - len(links) * 4)


def run(image, tag):
    objs, records = {}, {}
    for part, va in [('dep-*', LOCAL), ('node_runtime*', REMOTE)]:
        path, = OUT.glob(f'node_runtime_wave6_harness-{tag}.{part}cgu.0*.rcgu.o')
        obj = objs[va] = uc.Object(path.read_bytes())
        if va == LOCAL:
            arc, _, _ = symbol(obj, '9drop_slow')
            records[hex(ARC)] = compare(image, obj, ARC, arc)
        r = records[hex(va)] = compare(image, obj, va, arc)
        r['arc_ir'] = ir(path, arc, va == LOCAL)
        print(tag, part, sha(obj.data), hex(va), r['lsda'].hex(), 'equal')
    check(records[hex(LOCAL)]['text'] == records[hex(REMOTE)]['text'], 'object twins')
    for a, b in [(LOCAL, REMOTE), (REMOTE, LOCAL)]:
        obj = objs[a]
        _, sec, _ = symbol(obj, '..Box376OrArc$')
        check(uc.cause(obj.frame(sec, 0), image.frame(b)) == 'call-site-ranges', 'swap')
    obj = objs[LOCAL]
    _, sec, _ = symbol(obj, '..Box376OrArc$')
    i, pos, *_ = obj._sites[sec, 0]
    table, _ = obj.place(obj.relocations(i)[pos + 17])
    for desc, at, reason in [('pad', obj.sh[table][4] + 6, 'unwind'),
                             ('CFA', obj.sh[i][4] + pos + 23, 'unwind'),
                             ('opcode', obj.sh[sec][4] + 32, 'code'),
                             ('Arc addend', obj.rela[sec][4] + 16, 'relocation kind/addend')]:
        data = bytearray(obj.data)
        data[at] ^= 1
        try:
            compare(image, uc.Object(bytes(data)), LOCAL, arc)
        except ValueError as exc:
            check(str(exc) == reason, desc + ' rejected for wrong reason')
        else:
            raise ValueError('accepted corrupt ' + desc)
    print(tag, 'rejected both swaps, landing pad, CFA, opcode and Arc addend')
    return records


def split_control(image, paired):
    paths = sorted(OUT.glob('node_runtime_wave6_harness-split.dep-*.rcgu.o'))
    objects = {p: uc.Object(p.read_bytes()) for p in paths}
    def find(fragment):
        hit, = [(p, o) for p, o in objects.items() if any(
            fragment in name for names, *_ in o.functions() for name in names)]
        return hit
    path, caller = find('..Box376OrArc$')
    callee_path, callee = find('9drop_slow')
    check(path != callee_path, 'split control placement')
    arc, _, _ = symbol(callee, '9drop_slow')
    r = compare(image, caller, LOCAL, arc, 'call-site-ranges')
    helper = compare(image, callee, ARC, arc)
    r['arc_ir'] = ir(path, arc, False)
    check(r['text'] == paired[hex(LOCAL)]['text'] and helper['text'] == paired[hex(ARC)]['text']
          and r['lsda'] == paired[hex(REMOTE)]['lsda'], 'split control bytes')
    print('split', sha(caller.data), sha(callee.data), r['lsda'].hex(), 'call-site-ranges')
    return {hex(LOCAL): r, hex(ARC): helper}


def main():
    image = uc.load_target()
    check(sha(image.data) == SHA, 'pinned #115')
    print(HERE.name, SHA)
    s = image.secs['.rela.dyn']
    slots = {SLOT: ARC, FREE: 0x635de30, 0x64efa28: 0x5cad7b0}
    dyn = [r for r in struct.iter_unpack('<QQq', image.data[s['offset']:s['offset'] + s['size']])
           if r[0] in slots]
    check(sorted(dyn) == sorted((k, 8, v) for k, v in slots.items()), 'dynamic bindings')
    targets = {hex(v): target(image, v) for v in [LOCAL, REMOTE, ARC]}
    a, b = run(image, 'pair1'), run(image, 'pair2')
    check(a == b, 'independent emissions differ')
    raw = dict(target_sha256=SHA, target=targets, rela_dyn=dyn, objects=a, split=split_control(image, a),
               metrics=dict(compared=3, raw_code=0, relocation_only=3, unmatched=0,
                            normalized_frames=3, raw_lsda_equal=2, lsda_absent=1))
    text = json.dumps(raw, indent=2, default=bytes.hex) + '\n'
    if sys.argv[1:] == ['--emit']:
        (HERE / 'records.json').write_text(text)
    else:
        check(not sys.argv[1:] and text == (HERE / 'records.json').read_text(), 'record replay')
    print('PASS 3/3 normalized frames, 2/2 raw LSDAs, 1 absent, two emissions agree')


if __name__ == '__main__':
    main()
