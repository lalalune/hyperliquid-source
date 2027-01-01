#!/usr/bin/env python3
"""Harness variants that give 'padding' codecs a later FDE in the same object (RE-005, #3929).

  variant.py OUTDIR           build every variant into OUTDIR and compare its records with node #115
  variant.py --only=NAME,... OUTDIR   build only the named variants (with or without --write)
  variant.py --write OUTDIR   also store the equal records in records.json and mark those rows equal in
                              results.tsv (harness column names the variant)

A variant copies a serialization harness packet, replaces one source file with the committed file in
variants/, and rebuilds it. Mode 'templates' copies the packet under work/unwind-variants/ and runs its own
compile_templates(). Mode 'hook' builds a mirror of the repository under work/unwind-variants/<name>/ (symbolic
links to every top-level entry and every other packet, a real copy of this packet) and runs the packet's own
script under hook.py there, as collect.py does, saving every object it reads; the packet's own pass or fail does
not matter. Mode 'inplace' is for a packet whose script checks registry evidence paths, which fails in the
mirror: it replaces the file in this checkout (refusing when the file has local changes), runs the script under
hook.py and restores the file, checked by SHA-256. The 'hook' and 'inplace' variants add one function,
tail_probe (taking Box<u64> or u64), before fn main or inside the codec's module, or one more instance of the
codec's generic function, and keep it alive from main, so the object gets one more FDE. Three 'templates' variants
(vec-decode-varint, drop-and-vec-decode-wave1-varint, vec-decode-elem-unwind) are for call-site-range rows instead:
they replace a stand-in callee that LLVM proved nounwind (u64::decode, an element decoder) with one that may unwind,
as the #115 callee is treated, and leave the codec source unchanged. Every compiled function of the same size whose code equals the #115 body outside
relocation fields is a candidate, as in unwind.py; a row becomes 'equal' only when a candidate's whole record
(range, program, CIE, personality, LSDA, call sites) is equal.
Only the installed rustc and cargo are run; node #115 is parsed, never executed.
"""
import csv
import hashlib
import json
import runpy
import os
import shutil
import subprocess
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
ITEMS = PACKET.parent
sys.path.insert(0, str(ROOT / 'tools'))
sys.path.insert(0, str(PACKET))
import unwind_compare_115 as uc  # noqa: E402
import unwind  # noqa: E402

VARIANTS = [
    dict(name='vec-decode-elem-unwind', mode='templates', packet='RE-005-i3929-serialization-vec-decode',
         replace='types_crate.rs', source='variants/vec-decode-types_crate.rs', starts=['0x58253f0']),
    dict(name='drop-and-vec-decode-wave1-varint', mode='templates',
         packet='RE-005-i3907-serialization-drop-and-vec-decode-wave1', replace='bincode_fork.rs',
         source='variants/drop-and-vec-decode-wave1-bincode_fork.rs', starts=['0x232c140']),
    dict(name='vec-decode-varint', mode='templates', packet='RE-005-i3929-serialization-vec-decode',
         replace='bincode_fork.rs', source='variants/vec-decode-bincode_fork.rs',
         starts=['0x232be90', '0x232c3c0', '0x232c5f0', '0x232c8a0', '0x232cb60', '0x232cd90', '0x232cfe0',
                 '0x232d270', '0x232d520']),
    dict(name='encode-to-vec-val', mode='templates', packet='RE-005-i3929-serialization-encode-to-vec-and-u8x20',
         replace='app.rs', source='variants/encode-to-vec-val-app.rs',
         starts=['0x232bc10', '0x5822f70', '0x58230c0', '0x5823480', '0x58241f0']),
    dict(name='block-record-writers', mode='hook', packet='RE-005-node115-serialization-block-record-writers',
         script='rebuild.py', replace='harness/records.rs', source='variants/block-record-writers-records.rs',
         starts=['0x2702610', '0x4fb65f0']),
    dict(name='codec-wave5', mode='hook', packet='RE-005-node115-serialization-codec-wave5',
         script='rebuild.py', replace='harness/abci_greeting.rs', source='variants/codec-wave5-abci_greeting.rs',
         starts=['0x2ceaf00']),
    dict(name='qc-inline-votes', mode='hook', packet='RE-005-node115-serialization-qc-inline-votes',
         script='rebuild.py', replace='qc.rs', source='variants/qc-inline-votes-qc.rs', starts=['0x2e3c2e0']),
    dict(name='shared-blob', mode='hook', packet='RE-005-node115-serialization-shared-blob',
         script='rebuild.py', replace='shared.rs', source='variants/shared-blob-shared.rs', starts=['0x4e05f10']),
    dict(name='greeting-hash', mode='hook', packet='RE-005-node115-serialization-greeting-hash',
         script='rebuild.py', replace='greeting.rs', source='variants/greeting-hash-greeting.rs',
         starts=['0x582b520']),
    dict(name='client-specialization', mode='hook', packet='RE-005-node115-serialization-client-specialization',
         script='rebuild.py', replace='client.rs', source='variants/client-specialization-client.rs',
         starts=['0x27073e0']),
    dict(name='client-owners', mode='hook', packet='RE-005-node115-serialization-client-owners',
         script='rebuild.py', replace='client.rs', source='variants/client-owners-client.rs',
         starts=['0x4fbad90']),
    dict(name='vec-writer-twins', mode='inplace', packet='RE-005-node115-serialization-vec-writer-twins',
         script='rebuild.py', replace='harness/chunks.rs', source='variants/vec-writer-twins-chunks.rs',
         starts=['0x2a01300']),
    dict(name='u8x2048-inline-usize-pair-decode', mode='inplace',
         packet='RE-005-node115-serialization-u8x2048-inline-usize-pair-decode', script='rebuild.py',
         replace='harness/app/src/main.rs', source='variants/u8x2048-inline-usize-pair-decode-main.rs',
         starts=['0x2cd9710']),
    dict(name='evmkvs-decode-from-slice', mode='inplace', packet='RE-005-node115-serialization-evmkvs-decode-from-slice',
         script='rebuild.py', replace='harness/app/src/main.rs', source='variants/evmkvs-decode-from-slice-main.rs',
         starts=['0x5821940']),
    dict(name='signed-bundle', mode='hook', packet='RE-005-node115-serialization-signed-bundle',
         script='rebuild.py', replace='bundle.rs', source='variants/signed-bundle-bundle.rs', starts=['0x5b56660']),
    dict(name='proof-block', mode='hook', packet='RE-005-node115-serialization-proof-block',
         script='rebuild.py', replace='block.rs', source='variants/proof-block-block.rs', starts=['0x282daa0']),
    dict(name='header-inline-address', mode='inplace', packet='RE-005-node115-serialization-header-inline-address',
         script='replay.py', replace='replay.py', source='variants/header-inline-address-replay.py',
         starts=['0x2cdc130']),
    dict(name='vec-u8-decode-232bd60', mode='hook', packet='RE-005-node115-serialization-vec-u8-decode-232bd60',
         script='rebuild.py', replace='harness/app/src/main.rs', source='variants/vec-u8-decode-232bd60-main.rs',
         starts=['0x232bd60']),
    dict(name='codec-wave4', mode='hook', packet='RE-005-node115-serialization-codec-wave4',
         script='rebuild.py', replace='harness/peer_entry.rs', source='variants/codec-wave4-peer_entry.rs',
         starts=['0x26e5710', '0x5aaa460']),
]


def mirror(v):
    base = ROOT / 'work' / 'unwind-variants' / v['name']
    if base.exists():
        shutil.rmtree(base)
    (base / 'research' / 'work-items').mkdir(parents=True)
    for p in ROOT.iterdir():
        if p.name not in ('research', '.git'):
            os.symlink(p, base / p.name)
    for p in (ROOT / 'research').iterdir():
        if p.name != 'work-items':
            os.symlink(p, base / 'research' / p.name)
    for p in ITEMS.iterdir():
        if p.name != v['packet']:
            os.symlink(p, base / 'research' / 'work-items' / p.name)
    dst = base / 'research' / 'work-items' / v['packet']
    shutil.copytree(ITEMS / v['packet'], dst, ignore=shutil.ignore_patterns('__pycache__'))
    shutil.copy(PACKET / v['source'], dst / v['replace'])
    return base, dst


def build_hook(v, out):
    base, dst = mirror(v)
    dump = out / v['name']
    try:
        result = None
        for extra in (['--rebuild'], []):
            result = subprocess.run([sys.executable, '-B', str(PACKET / 'hook.py'), str(dump), str(dst / v['script'])] + extra,
                                    cwd=dst, capture_output=True, text=True, timeout=1800)
            if list(dump.glob('*.o')):
                break
        else:
            raise SystemExit('hook.py produced no objects: ' + (result.stderr.strip() if result else ''))
    finally:
        shutil.rmtree(base)
    return [(p.stem, uc.Object(p.read_bytes())) for p in sorted(dump.glob('*.o'))]


def build_inplace(v, out):
    """For a packet whose script reads registry evidence (which a mirror of symbolic links fails): replace the
    file in this checkout, run the script under hook.py, and restore the file, checked by SHA-256."""
    path = ITEMS / v['packet'] / v['replace']
    rel = str(path.relative_to(ROOT))
    if subprocess.run(['git', 'diff', '--quiet', 'HEAD', '--', rel], cwd=ROOT).returncode:
        raise SystemExit('%s has local changes; not replacing it' % rel)
    orig = path.read_bytes()
    dump = out / v['name']
    try:
        shutil.copy(PACKET / v['source'], path)
        for cwd, extra in ((path.parent, ['--rebuild']), (path.parent, []), (ITEMS / v['packet'], ['--rebuild']),
                           (ITEMS / v['packet'], []), (ROOT, ['--rebuild']), (ROOT, [])):
            result = subprocess.run([sys.executable, '-B', str(PACKET / 'hook.py'), str(dump),
                                     str(ITEMS / v['packet'] / v['script'])] + extra,
                                    cwd=cwd, capture_output=True, text=True, timeout=1800)
            if list(dump.glob('*.o')):
                break
        else:
            raise SystemExit('hook.py produced no objects: ' + result.stderr.strip())
    finally:
        path.write_bytes(orig)
    if hashlib.sha256(path.read_bytes()).digest() != hashlib.sha256(orig).digest():
        raise SystemExit('%s was not restored' % rel)
    return [(p.stem, uc.Object(p.read_bytes())) for p in sorted(dump.glob('*.o'))]


def build_templates(v, out):
    work = ROOT / 'work' / 'unwind-variants' / v['name']
    if work.exists():
        shutil.rmtree(work)
    shutil.copytree(ITEMS / v['packet'], work, ignore=shutil.ignore_patterns('__pycache__'))
    shutil.copy(PACKET / v['source'], work / v['replace'])
    target = out / (v['name'] + '-target')
    runpy.run_path(str(work / 'rebuild.py'))['compile_templates'](target_dir=target)
    objs = sorted(p for p in target.glob('*/deps/app*.o'))
    shutil.rmtree(work)
    return [(hashlib.sha256(p.read_bytes()).hexdigest()[:16], uc.Object(p.read_bytes())) for p in objs]


def main(argv):
    write = '--write' in argv
    out = Path([a for a in argv if not a.startswith('--')][0]).resolve()
    target = uc.load_target()
    records = json.loads((PACKET / 'records.json').read_text())
    rows = list(csv.DictReader((PACKET / 'results.tsv').open(), delimiter='\t'))
    by = dict((r['start'], r) for r in rows)
    changed = 0
    only = [a.split('=', 1)[1].split(',') for a in argv if a.startswith('--only=')]
    for v in VARIANTS:
        if only and v['name'] not in only[0]:
            continue
        objs = dict(hook=build_hook, inplace=build_inplace, templates=build_templates)[v['mode']](v, out)
        for start in v['starts']:
            a = int(start, 16)
            frame = target.frame(a)
            code = target.body(a, frame['range'])
            best = None
            for h, obj in objs:
                places = list(obj.frame_places())
                for names, s, off, size in obj.functions():
                    if size != frame['range']:
                        continue
                    body, fields = obj.body(s, off, size)
                    if not (uc.same_code(body, fields, code) and obj.relaxed(s, off, body, code)):
                        continue
                    have = obj.frame(s, off)
                    diff = uc.differences(have, frame)
                    print('%s %s %s %s fde %d of %d: %s' % (v['name'], start, h, names[0], places.index((s, off)),
                                                           len(places), ', '.join(diff) or 'equal'))
                    if not diff and best is None:
                        best = (h, names[0], have)
            print('%s %s: %s (was %s)' % (v['name'], start, 'equal' if best else 'not equal', by[start]['result']))
            if best and write:
                records[start] = unwind.encode(best[2])
                by[start].update(result='equal', harness='RE-005-node115-serialization-unwind-records@variant.py:'
                                 + v['name'], object=best[0], symbol=best[1])
                changed += 1
    if write:
        with (PACKET / 'results.tsv').open('w', newline='') as fh:
            w = csv.DictWriter(fh, ['start', 'bytes', 'result', 'harness', 'object', 'symbol'], delimiter='\t',
                               lineterminator='\n')
            w.writeheader()
            w.writerows(rows)
        (PACKET / 'records.json').write_text(json.dumps(records, indent=0, sort_keys=True) + '\n')
        print('rows set equal: %d' % changed)
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
