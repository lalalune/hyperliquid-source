"""RE-002 #11364: unwind records of `other-build` windows, compiled with the build settings of their own packet.

The bulk comparison (RE-002-node115-unwind-comparison/compare.py --build) compiles each harness crate once with
its own Cargo profile. Packets whose functions need several codegen-unit counts, features or a fixed checkout path
are left `other-build` in its open.tsv. This script runs the build that such a packet itself documents (builds.json:
the packet's own script, its variants and its fixed path), reads every object of every variant with the reader and
binding rule of compare.py, and records the unwind verdict of each compared window that the bulk results lack.

  verify.py                     recheck results.tsv against the node and the registry (no compiler)
  verify.py --build PACKET...   run the packet's documented build into work/build-variants/<packet>, then read it
  verify.py --ingest PACKET DIR read the variant folders below DIR (an earlier run of the same build)
  verify.py --report            write results.tsv, records.jsonl, summary.json and callsites.json from the ledger
  verify.py --rebuild-callsites build family_b as committed and with unix_millis in another crate (~5 min)

Every run also rechecks callsites.json: for each window whose compiled table differs from the node's in call-site
rows, the calls and tail jumps whose row differs, and from the node's code why none of them can unwind.

A window is bound to a compiled function when its code is equal outside relocation fields (compare.py's rule);
its verdict is the best one any bound compiled record reaches. The node is parsed, never executed, and no compiled
harness is run.
"""
import argparse
from collections import Counter, defaultdict
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BULK = ROOT / 'research/work-items/RE-002-node115-unwind-comparison'
spec = importlib.util.spec_from_file_location('unwind_bulk_compare', BULK / 'compare.py')
compare = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compare)
unwind = compare.unwind
WORK = ROOT / 'work/build-variants'
TRIPLE = compare.TRIPLE
RANK = ('equal', 'padding')
spec = importlib.util.spec_from_file_location('callsite_windows', HERE.parent / 'RE-002-i11364-callsite-windows/verify.py')
callsites = importlib.util.module_from_spec(spec)
spec.loader.exec_module(callsites)


def bulk_results():
    out = {}
    for line in (BULK / 'results.tsv').read_text(encoding="utf-8").splitlines()[1:]:
        start, result = line.split('\t')[:2]
        out[int(start, 16)] = result
    return out


def owners():
    """Window start -> packet of its registry source (several packets may register the same start)."""
    sys.path.insert(0, str(ROOT / 'tools'))
    import byte_progress
    out = {}
    for w in byte_progress.load_registry(ROOT)['windows']:
        path = w.get('source', {}).get('path', '')
        if path.startswith('research/work-items/'):
            out.setdefault(w['start'], path.split('/')[2])
    return out


def open_packets():
    """packet -> (reason, starts) from the bulk open.tsv."""
    out = {}
    for line in (BULK / 'open.tsv').read_text(encoding="utf-8").splitlines()[1:]:
        packet, reason, _, _, _, starts = line.split('\t')
        out[packet] = (reason, [int(s, 16) for s in starts.split()])
    return out


def variant_folders(out):
    """Each variant is one target directory below out; its objects are below its target triple if present."""
    for folder in sorted(p for p in out.iterdir() if p.is_dir()):
        objects = folder / TRIPLE if (folder / TRIPLE).is_dir() else folder
        if any(objects.rglob('*.o')):
            yield folder.name, objects


def ingest(ledger, packet, out):
    # Ledger.note keeps the compiled record only for results outside compare.SAME; here padding is kept as well,
    # so that check() can show that only the end-of-object padding differs.
    same, compare.SAME = compare.SAME, ('equal',)
    try:
        for name, folder in variant_folders(out):
            began = time.time()
            row = ledger.add_objects(f'{packet}@{name}', list(compare.objects(folder)), '', time.time() - began)
            print(json.dumps(row), flush=True)
    finally:
        compare.SAME = same
    ledger.save()


def build(ledger, packet, plan):
    out = WORK / packet
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    command = [word.replace('{out}', str(out)) for word in plan['command']]
    began = time.time()
    run = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
    (WORK / f'{packet}.log').write_text(run.stdout + run.stderr, encoding="utf-8")
    print(packet, 'exit', run.returncode, f'{time.time() - began:.0f}s', flush=True)
    unwind.require(run.returncode == 0 or bool(plan.get("check_may_fail")), f'{packet}: build failed')
    ingest(ledger, packet, out)
    shutil.rmtree(out)


def report(ledger, target):
    """Windows the bulk results lack, or where a variant build reaches a better verdict than the bulk run."""
    bulk, packets = bulk_results(), open_packets()
    owner = {**owners(), **{s: p for p, (_, starts) in packets.items() for s in starts}}
    names = [h['name'] for h in ledger.harnesses]
    rows, records = ['start\tpacket\tbulk\tresult\trecord\tseen\tliteral\tbuild\tsymbol'], []
    totals = defaultdict(Counter)
    for start, row in sorted(ledger.rows.items()):
        if start not in ledger.windows:
            continue
        result = compare.verdict(row)
        before = bulk.get(start, '-')
        better = result in RANK and (before not in RANK or RANK.index(result) < RANK.index(before))
        if before != '-' and not better:
            continue
        ident, (_, harness, symbol, literal) = next((k, v) for k, v in row.items() if v[0] == result)
        packet = owner.get(start, '-')
        rows.append(f'{start:x}\t{packet}\t{before}\t{result}\t{ident}\t{len(row)}\t{literal}\t{names[harness]}\t'
                    f'{symbol}')
        fde, lsda = compare.record_bytes(target, start)
        group = 'open' if before == '-' else 'improved'
        totals[f'{group}.{result}'].update(windows=1, fde_bytes=fde, lsda_bytes=lsda,
                                           under_8_literal_bytes=int(literal < compare.WEAK))
        if result != 'equal':
            records.append(dict(start=f'{start:x}', result=result, record=ident, harness=names[harness],
                                symbol=symbol, **compiled_record(ledger, start, ident)))
    (HERE / 'results.tsv').write_text('\n'.join(rows) + '\n', encoding="utf-8")
    (HERE / 'records.jsonl').write_text(''.join(json.dumps(r, sort_keys=True) + '\n' for r in records), encoding="utf-8")
    coverage = {}
    for packet, (reason, starts) in packets.items():
        done = sum(1 for s in starts if s in ledger.rows)
        if done or any(h['name'].startswith(packet + '@') for h in ledger.harnesses):
            coverage[packet] = dict(reason=reason, windows=len(starts), with_result=done,
                                    equal=sum(1 for s in starts if s in ledger.rows
                                              and compare.verdict(ledger.rows[s]) == 'equal'))
    builds = [dict(name=h['name'], functions=h['functions'], bound=h['bound'], new_windows=h['new_windows'],
                   new_equal=h['new_equal']) for h in ledger.harnesses]
    out = dict(target_sha256=unwind.SHA256, rustc='1.95.0 (59807616e 2026-04-14)',
               totals={k: dict(v) for k, v in sorted(totals.items())}, packets=coverage, builds=builds)
    (HERE / 'summary.json').write_text(json.dumps(out, indent=1) + '\n', encoding="utf-8")
    return out


def compiled_record(ledger, start, ident):
    """The compiled record of a disagreement, as compare.Ledger.note kept it."""
    path = ledger.path.with_suffix('.disagreements')
    for line in path.read_text(encoding="utf-8").splitlines() if path.exists() else ():
        row = json.loads(line)
        if row['start'] == f'{start:x}' and row['record'] == ident:
            return {k: row[k] for k in ('cfa', 'lsda', 'sites') if k in row}
    return {}


def check(target, rows=None, records=None, ledger=None):
    """Recheck every committed verdict that can be decided from the node alone."""
    ledger = ledger or compare.ledger()
    windows, bulk = compare.registry_windows(target), {va: row[0] for va, row in ledger.items()}
    if rows is None:
        rows = [line.split('\t') for line in (HERE / 'results.tsv').read_text(encoding="utf-8").splitlines()[1:]]
    if records is None:
        records = [json.loads(line) for line in (HERE / 'records.jsonl').read_text(encoding="utf-8").splitlines()]
    kept = {r['start']: r for r in records}
    totals, dropped = defaultdict(Counter), 0
    for start, packet, before, result, ident, seen, literal, build, symbol in rows:
        va = int(start, 16)
        if va not in windows:
            dropped += 1
            continue
        frame = target.frame(va)
        unwind.require((compare.digest(frame) == ident) == (result == 'equal'), f'{start}: verdict {result}')
        # The bulk verdict named here may since have been closed by a later kept build (compare.closed_by_kept_build);
        # any other change to it fails.
        unwind.require(bulk.get(va, '-') == before or compare.closed_by_kept_build(target, va, before, ledger),
                       f'{start}: bulk result changed')
        if result == 'padding':
            cfa = bytes.fromhex(kept[start]['cfa'])
            unwind.require(cfa != frame['cfa'] and unwind.trimmed(cfa) == unwind.trimmed(frame['cfa']),
                           f'{start}: padding')
        elif result != 'equal':
            unwind.require(start in kept, f'{start}: compiled record kept')
        fde, lsda = compare.record_bytes(target, va)
        totals[f'{"open" if before == "-" else "improved"}.{result}'].update(
            windows=1, fde_bytes=fde, lsda_bytes=lsda, under_8_literal_bytes=int(int(literal) < compare.WEAK))
    saved = json.loads((HERE / 'summary.json').read_text(encoding="utf-8"))
    unwind.require({k: dict(v) for k, v in sorted(totals.items())} == saved['totals'], 'totals')
    return len(rows), dropped, saved['totals']


def controls(target):
    """Mutated inputs that check() must reject."""
    rows = [line.split('\t') for line in (HERE / 'results.tsv').read_text(encoding="utf-8").splitlines()[1:]]
    records = [json.loads(line) for line in (HERE / 'records.jsonl').read_text(encoding="utf-8").splitlines()]
    equal = next(i for i, r in enumerate(rows) if r[3] == 'equal')
    other = next((i for i, r in enumerate(rows) if r[3] != 'equal'), None)
    padded = next((i for i, r in enumerate(rows) if r[3] == 'padding'), None)
    cases = []
    bad = [list(r) for r in rows]
    bad[equal][4] = ('0' if bad[equal][4][0] != '0' else '1') + bad[equal][4][1:]
    cases.append(('equal record digest altered', bad, records))
    bad = [list(r) for r in rows]
    bad[equal][3] = 'padding'
    cases.append(('equal window relabelled padding', bad, records))
    bad = [list(r) for r in rows]
    bad[equal][2] = 'call-site-ranges'
    cases.append(('bulk result invented', bad, records))
    bad = [list(r) for r in rows]
    del bad[equal]
    cases.append(('one equal window dropped', bad, records))
    if other is not None:
        bad = [list(r) for r in rows]
        bad[other][4] = compare.digest(target.frame(int(bad[other][0], 16)))
        cases.append(('differing window claimed equal', bad, records))
    if padded is not None:
        start = rows[padded][0]
        changed = [dict(r, cfa=r['cfa'][:-2] + ('00' if r['cfa'][-2:] != '00' else '01')) if r['start'] == start
                   else r for r in records]
        cases.append(('padding record changed in its program', rows, changed))
    out = []
    for name, case_rows, case_records in cases:
        try:
            check(target, case_rows, case_records)
            out.append((name, 'ACCEPTED'))
        except (SystemExit, Exception):
            out.append((name, 'rejected'))
    return out


def jump_table(target, insns, at):
    """Targets of the bounded jump table that ends in the register jmp at index `at`, or None.
    Shape: cmp reg, N; ja ...; lea base, [rip+table]; movsxd reg, [base+reg*4]; add reg, base; jmp reg."""
    if at < 5:
        return None
    cmp, ja, lea, load, add, jmp = insns[at - 5:at + 1]
    if not (cmp.mnemonic == 'cmp' and ja.mnemonic == 'ja' and lea.mnemonic == 'lea' and load.mnemonic == 'movsxd'
            and add.mnemonic == 'add' and cmp.operands[1].type == callsites.capstone.x86.X86_OP_IMM):
        return None
    table = lea.address + lea.size + lea.operands[1].mem.disp
    count = cmp.operands[1].imm + 1
    name = next(n for n, sec in target.secs.items() if sec['address'] <= table < sec['address'] + sec['size'])
    at = target._offset(name, table)
    raw = target.data[at:at + 4 * count]
    return [table + int.from_bytes(raw[i:i + 4], 'little', signed=True) for i in range(0, len(raw), 4)]


def cannot_unwind(target, callee):
    """How the node shows that a callee never unwinds, or None. 'sdallocx': jemalloc's sized free, declared nounwind
    by Rust. 'leaf': an FDE without exception table whose body has no call, and whose only jumps out of straight-line
    code are bounded jump tables into its own range."""
    if callsites.is_sdallocx(callee):
        return 'sdallocx'
    address = int(callee, 16) if callee.startswith('0x') else None
    if callee.startswith('got '):
        name = target.slots.get(int(callee.split()[1], 16))
        address = int(name, 16) if name and name.startswith('0x') else None
    if address is None or address not in target.fdes or target.fdes[address]['lsda'] is not None:
        return None
    end = target.fdes[address]['end']
    insns = callsites.instructions(target, address, end)
    for n, i in enumerate(insns):
        if i.mnemonic == 'call':
            return None
        if i.mnemonic.startswith('j'):
            op = i.operands[0]
            if op.type == callsites.capstone.x86.X86_OP_IMM:
                if not address <= op.imm < end:
                    return None
            else:
                entries = jump_table(target, insns, n)
                if not entries or not all(address <= e < end for e in entries):
                    return None
    return 'leaf'


def row_differences(target, start, compiled_lsda):
    """Every call or tail jump whose call-site row differs between the node's table and a compiled one."""
    end = target.fdes[start]['end']
    insns = callsites.instructions(target, start, end)
    names = callsites.targets(target, insns)
    node_sites = target.frame(start)['sites'] or []
    compiled_sites = callsites.call_sites(bytes.fromhex(compiled_lsda))
    out = []
    for n, i in enumerate(insns):
        tail = False
        if i.mnemonic == 'jmp':
            if i.operands[0].type == callsites.capstone.x86.X86_OP_IMM:
                tail = not start <= i.operands[0].imm < end
            else:   # a switch inside the function is not a transfer out of it
                entries = jump_table(target, insns, n)
                tail = not entries or not all(start <= e < end for e in entries)
        if i.mnemonic != 'call' and not tail:
            continue
        # The personality looks up the return address minus one; a tail jump leaves no return address in this frame.
        ip = i.address + i.size - 1 - start if i.mnemonic == 'call' else i.address - start
        rows = [next((tuple(s[2:]) for s in sites if s[0] <= ip < s[0] + s[1]), None)
                for sites in (node_sites, compiled_sites)]
        if rows[0] == rows[1]:
            continue
        callee = names.get(i.address) or f'{i.operands[0].imm:#x}'
        kind = 'tail jump' if tail else (cannot_unwind(target, callee) or 'may unwind')
        out.append(dict(offset=i.address - start, instruction=i.mnemonic, callee=callee,
                        node=list(rows[0]) if rows[0] else None, compiled=list(rows[1]) if rows[1] else None,
                        kind=kind))
    return out


def callsite_check(target, records=None):
    """The kept compiled tables of the windows that differ in call-site rows. Behaviour is the same when every
    differing row belongs to a call whose callee the node shows cannot unwind, or to a tail jump (which leaves no
    return address to look up), so that no call that can unwind is treated differently."""
    if records is None:
        records = [json.loads(line) for line in (HERE / 'records.jsonl').read_text(encoding="utf-8").splitlines()]
    out = {}
    for r in records:
        if r['result'] != 'call-site-ranges':
            continue
        diffs = row_differences(target, int(r['start'], 16), r['lsda'])
        unwind.require(bool(diffs), f'{r["start"]}: no differing row')
        out[r['start']] = dict(rows=diffs, same_behaviour=all(d['kind'] != 'may unwind' for d in diffs))
    return out


def callsite_controls(target):
    """The check must reject a compiled table that drops the landing pad of a call that can unwind."""
    records = [json.loads(line) for line in (HERE / 'records.jsonl').read_text(encoding="utf-8").splitlines()]
    out = []
    for r in records:
        if r['result'] != 'call-site-ranges':
            continue
        start = int(r['start'], 16)
        insns = callsites.instructions(target, start, target.fdes[start]['end'])
        names = callsites.targets(target, insns)
        sites = callsites.call_sites(bytes.fromhex(r['lsda']))
        victim = next((i for i in insns if i.mnemonic == 'call' and not cannot_unwind(
            target, names.get(i.address) or f'{i.operands[0].imm:#x}') and any(
            s[0] <= i.address + i.size - 1 - start < s[0] + s[1] and s[2] for s in sites)), None)
        if victim is None:
            continue
        ip = victim.address + victim.size - 1 - start
        kept = [s for s in sites if not s[0] <= ip < s[0] + s[1]]
        table = encode_sites(bytes.fromhex(r['lsda']), kept)
        same = callsite_check(target, [dict(r, lsda=table.hex())])[r['start']]['same_behaviour']
        out.append((f'{r["start"]}: pad of +{victim.address - start:#x} dropped, same behaviour claimed',
                    'ACCEPTED' if same else 'rejected'))
    # 0x3f420f0 has an exception table and calls _Unwind_Resume; 0x1567990 with one call added is no longer a leaf.
    out.append(('0x3f420f0 called a callee that cannot unwind',
                'ACCEPTED' if cannot_unwind(target, '0x3f420f0') else 'rejected'))
    body = target.body
    target.body = lambda at, size: (b'\xe8\0\0\0\0' + body(at, size)[5:]) if at == 0x1567990 else body(at, size)
    try:
        out.append(('0x1567990 with a call in place of its first bytes called a leaf',
                    'ACCEPTED' if cannot_unwind(target, '0x1567990') else 'rejected'))
    finally:
        target.body = body
    return out


def encode_sites(blob, rows):
    """The LSDA `blob` with its uleb128 call-site table replaced by `rows` (header and action table kept)."""
    def uleb(value):
        out = bytearray()
        while True:
            byte, value = value & 127, value >> 7
            out.append(byte | (128 if value else 0))
            if not value:
                return bytes(out)

    def read(at):
        value = shift = 0
        while True:
            value |= (blob[at] & 127) << shift
            at, shift = at + 1, shift + 7
            if not blob[at - 1] & 128:
                return value, at
    unwind.require(blob[0] == 0xff, 'LPStart omitted')
    at = 2
    if blob[1] != 0xff:
        type_offset, at = read(2)
    unwind.require(blob[at] == 0x01, 'uleb128 call sites')
    length, body = read(at + 1)
    table = b''.join(uleb(v) for row in rows for v in row)
    tail = bytes([0x01]) + uleb(len(table)) + table + blob[body + length:]
    if blob[1] == 0xff:
        return bytes([0xff, 0xff]) + tail
    # The type table offset counts from the end of its own field; the type table stays at the end of the blob.
    return bytes([0xff, blob[1]]) + uleb(type_offset - (len(blob) - at) + len(tail)) + tail


PATCH = HERE / 'unix-millis-other-crate.patch'
FAMILY_B = 'research/work-items/RE-002-node115-serde-family-b'
MOVED = {'1826cd0', '2fab5b0', '47fea80'}


def rebuild_callsites(target):
    """Build the family_b harness (rmp+content, 16 codegen units, as builds.json) as committed and with
    `Time::unix_millis` moved into the crate alt_u256 (PATCH, reverted afterwards); return every window whose verdict
    differs between the two builds."""
    verdicts = {}
    for label, patched in (('as-committed', False), ('other-crate', True)):
        out = WORK / f'callsites-{label}'
        shutil.rmtree(out, ignore_errors=True)
        out.mkdir(parents=True)
        if patched:
            subprocess.run(['git', 'apply', str(PATCH)], cwd=ROOT, check=True)
        try:
            env = dict(os.environ, CARGO_INCREMENTAL='0', CARGO_TARGET_DIR=str(out / 'target'),
                       CARGO_PROFILE_RELEASE_CODEGEN_UNITS='16',
                       CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS='-C save-temps -C symbol-mangling-version=v0')
            # The final link of family_b_bin fails (see builds.json); every object is written before it.
            subprocess.run(['cargo', '+1.95.0', 'build', '-q', '--release', '--offline', '--locked', '--target', TRIPLE,
                            '--manifest-path', f'{FAMILY_B}/harness/Cargo.toml', '--features', 'rmp,content'],
                           cwd=ROOT, env=env, capture_output=True)
        finally:
            if patched:
                subprocess.run(['git', 'apply', '-R', str(PATCH)], cwd=ROOT, check=True)
        unwind.require(subprocess.run(['git', 'diff', '--quiet', '--', f'{FAMILY_B}/harness'], cwd=ROOT).returncode == 0,
                       'family_b harness restored')
        same, compare.SAME = compare.SAME, ('equal',)
        try:
            ledger = compare.Ledger(target, out / 'ledger.pickle')
            ledger.add_objects(label, list(compare.objects(out / 'target' / TRIPLE)), '', 0)
        finally:
            compare.SAME = same
        verdicts[label] = {f'{s:x}': compare.verdict(r) for s, r in ledger.rows.items()}
        print(label, json.dumps(Counter(verdicts[label].values())), flush=True)
        shutil.rmtree(out)
    before, after = verdicts['as-committed'], verdicts['other-crate']
    return {s: [before.get(s), after.get(s)] for s in sorted(set(before) | set(after)) if before.get(s) != after.get(s)}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--build', nargs='+', metavar='PACKET')
    ap.add_argument('--ingest', nargs=2, metavar=('PACKET', 'DIR'))
    ap.add_argument('--report', action='store_true')
    ap.add_argument('--rebuild-callsites', action='store_true', help='build family_b with and without PATCH')
    args = ap.parse_args()
    target = unwind.load_target()
    if args.build or args.ingest or args.report:
        plans = json.loads((HERE / 'builds.json').read_text(encoding="utf-8"))
        ledger = compare.Ledger(target, WORK / 'ledger.pickle')
        for packet in args.build or ():
            build(ledger, packet, plans[packet])
        if args.ingest:
            ingest(ledger, args.ingest[0], Path(args.ingest[1]))
        if args.report:
            print(json.dumps(report(ledger, target)['totals'], indent=1))
    if args.rebuild_callsites:
        changed = rebuild_callsites(target)
        print('windows whose verdict changes when unix_millis is in another crate:', json.dumps(changed))
        unwind.require(changed == {s: ['call-site-ranges', 'equal'] for s in MOVED}, 'other-crate rebuild')
    rows, dropped, totals = check(target)
    print(f'{rows} windows rechecked against #115, {dropped} no longer registered as compared')
    print(json.dumps(totals, indent=1))
    results = controls(target)
    differences = callsite_check(target)
    if args.report:
        (HERE / 'callsites.json').write_text(json.dumps(differences, indent=1, sort_keys=True) + '\n', encoding="utf-8")
    unwind.require(json.loads((HERE / 'callsites.json').read_text(encoding="utf-8")) == differences, 'callsites.json')
    for start, found in differences.items():
        diffs = found['rows']
        print(f'{start} same behaviour {found["same_behaviour"]}: ' + '; '.join(f'+{d["offset"]:#x} {d["instruction"]} {d["callee"]} node {d["node"]} '
                                        f'compiled {d["compiled"]} ({d["kind"]})' for d in diffs))
    results += callsite_controls(target)
    for name, outcome in results:
        print(f'control: {name}: {outcome}')
    unwind.require(all(outcome == 'rejected' for _, outcome in results), 'a negative control was accepted')


if __name__ == '__main__':
    main()
