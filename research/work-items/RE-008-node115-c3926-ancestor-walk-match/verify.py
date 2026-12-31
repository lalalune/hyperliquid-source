"""RE-008 #3926 consensus-3926. Exact rebuild of node #115 0x2e20b00.

Reuses the step2-b capture, placement, interpreter oracle, native fixtures and
controls unchanged; only walk.rs differs. Only the scratch-built Rust fixture
runner executes natively. No Cargo resolution, network, keys or chain actions.
"""
import hashlib
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile

STEP2B = Path('research/work-items/RE-008-node115-i3926-step2-b')
sys.path.insert(0, str(STEP2B))
import verify as base  # noqa: E402  step2-b library (digest-pinned below)
import oracle  # noqa: E402
from oracle import WALK, check  # noqa: E402

P = Path('research/work-items/RE-008-node115-c3926-ancestor-walk-match')
W = Path('work/c3926-ancestor-walk-match')
SHARD = Path('research/byte-windows/consensus-3926-dec24.json')
# step2-b library inputs this packet relies on, pinned at their reviewed digests.
LIBRARY = {
    STEP2B/'verify.py': 'c733c4c278bc494cb4ff2fa31f4f503e029106f7eda8300664af931a02a4e9df',
    STEP2B/'oracle.py': 'bdc04ffb703eea4df5e17d374034f5a0a27408063bec472c988ec95b6639c3e9',
    STEP2B/'cases.rs': '9bf8cb38f9e1475c803aa467f0b2e3fa1a5c0abaf991767be34a7aad20f28a7c',
    STEP2B/'walk.rs': 'f90edfdfd8de78fa958ce0d7c5483f7c3944261e68f1a9555f89f05dfa928f27',
}
FOUR_CGU_WALK = 1043


def sha(b):
    return hashlib.sha256(b).hexdigest()


def prepare(d):
    """step2-b scratch layout with this packet's walk.rs and step2-b cases.rs."""
    inputs = base.prepare(d)
    (d/'walk.rs').write_bytes((P/'walk.rs').read_bytes())
    check((d/'cases.rs').read_bytes() == (STEP2B/'cases.rs').read_bytes(), 'cases.rs')
    return {f.name: sha(f.read_bytes()) for f in sorted(d.glob('*.rs'))}


def compile_into(d, options):
    d.mkdir()
    inputs = prepare(d)
    sp.run([base.RC, *base.FLAGS, *options, 'walk.rs'], check=True, cwd=d)
    return inputs, {f.name: f.read_bytes() for f in sorted(d.glob('*.o'))}


def measurement(compiled, target):
    """Every one of the four bodies, the walk included, must place equal."""
    rows, placed = {}, {}
    for va, b in target.items():
        name, sym, raw, rels = compiled[va]
        linked, fields, rela = base.place(va, compiled)
        placed[va] = linked
        first, second = base.operands(b, va), base.operands(linked, va)
        check([r[2] for r in first] == [r[2] for r in second] ==
              [hex(int(dst, 16)+a+4) for _, _, a, _, dst in rela], 'endpoint sequence')
        rawdiff = base.changed(raw, b)
        diffs = base.changed(linked, b)
        check(set(rawdiff)-fields == set(diffs), 'unresolved relocation')
        row = dict(object=name, symbol=sym, source_length=len(raw), target_length=len(b),
                   source=raw.hex(), placed=linked.hex(), target=b.hex(),
                   source_sha256=sha(raw), placed_sha256=sha(linked), target_sha256=sha(b),
                   rela=rela, target_refs=first, placed_refs=second,
                   raw_differences=rawdiff, placed_differences=diffs,
                   raw_equal_bytes=len(b)-len(rawdiff), placed_equal_bytes=len(b)-len(diffs),
                   fields_bytes=len(fields))
        if va == WALK:
            check(len(raw) == len(b) == 1519 and not diffs, 'walk must place equal')
        if diffs:
            # The 0x246fa80 release keeps its two reversed independent move pairs.
            check(va == base.DROP and len(diffs) == 14, 'unmatched helper')
            row['status'] = 'unmatched'
        else:
            row['status'] = 'relocation-qualified'
            for pos in range(len(b)):
                mutant = bytearray(linked)
                mutant[pos] ^= 1
                check(bytes(mutant) != b, 'placed mutation')
            row['low_bit_controls'] = len(b)
        rows[hex(va)] = row
        print(hex(va), row['status'], len(raw), len(b), len(rels),
              row['raw_equal_bytes'], row['placed_equal_bytes'])
    return rows, placed


def controls(target, results, d):
    """step2-b's four target/source mutations, applied to this walk.rs."""
    old = base.P
    base.P = P
    try:
        return base.controls(target, results, d)
    finally:
        base.P = old


def main():
    for f, digest in LIBRARY.items():
        check(sha(f.read_bytes()) == digest, str(f))
    W.mkdir(parents=True, exist_ok=True)
    os.environ['TMPDIR'] = str(W.resolve())
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    compiler = sp.check_output([base.RC, '-vV'], text=True)
    check('59807616e1fa2540724bfbac14d7976d7e4a3860' in compiler and
          'host: x86_64-unknown-linux-gnu' in compiler, 'compiler')
    print(P.name, '#3926', base.SHA)
    print(compiler.strip())
    print('object rustc', *base.FLAGS, *base.OBJECT, 'walk.rs')
    target, capture_records = base.capture(base.NODE.read_bytes())
    with tempfile.TemporaryDirectory(dir=W) as tmp:
        root = Path(tmp)
        inp, first = compile_into(root/'a', base.OBJECT)
        check((inp, first) == compile_into(root/'b', base.OBJECT), 'two clean object builds')
        print('two clean serial builds identical:', len(first), 'objects')
        compiled = base.functions(first)
        records, placed = measurement(compiled, target)
        check(placed[WALK] == target[WALK], 'walk placed equality')
        # Same source with four CGUs stays an independent negative extent control.
        four_inputs, four = compile_into(root/'four', base.OBJECT[:-1]+['-Ccodegen-units=4'])
        check(four_inputs == inp, 'same source')
        fname, fsym, fraw, frels = walk_only(four)
        check(len(fraw) == FOUR_CGU_WALK, 'four CGU control')
        baseline = dict(object=fname, symbol=fsym, object_sha256=sha(four[fname]),
                        length=len(fraw), sha256=sha(fraw), relocations=frels)
        print('four-unit walk', len(fraw), 'bytes, unmatched')
        d = root/'a'
        sp.run([base.RC, *base.FLAGS, *base.NATIVE, 'walk.rs', '-o', 'replay'], cwd=d, check=True)
        jumps = base.align_jumps(target[WALK], placed[WALK])
        check(all(a == b for a, b, *_ in jumps), 'transfer addresses')
        results, coverage = base.compare_cases(target, placed, d/'replay', jumps)
        probes = base.forced_edges(target, placed, jumps, coverage)
        negatives = controls(target, results, d)
        body, rels = compiled[WALK][2], compiled[WALK][3]
        relocations = [dict(offset=at, width=4, kind=kind, addend=add, symbol=name)
                       for at, kind, add, name in rels]
        report = dict(issue=3926, worker='consensus-3926', node115=base.SHA,
                      library=dict((str(k), v) for k, v in LIBRARY.items()),
                      inputs=base.INPUTS, compiler=compiler, source_hashes=inp,
                      object_hashes={p: sha(b) for p, b in first.items()},
                      capture=capture_records, comparison=records, baseline=baseline,
                      controls=negatives, forced=probes, transfers=jumps,
                      branch_counts=coverage, walk_relocations=relocations)

        def encode(obj):
            return (json.dumps(obj, sort_keys=True, indent=2)+'\n').encode()
        blobs = {P/'records.json': encode(report), P/'walk.hex': (body.hex()+'\n').encode(),
                 P/'cases.jsonl': b''.join((json.dumps(r, separators=(',', ':'), sort_keys=True)+'\n').encode()
                                          for r in results)}
        window = dict(id='node115-consensus-ancestor-walk-2e20b00',
                      label='Consensus pending ancestor walk and transaction set (0x2e20b00)',
                      target='node115', component='consensus',
                      start=WALK, end=WALK+len(target[WALK]), target_body_sha256=sha(target[WALK]),
                      source=dict(path=str(P/'walk.hex'), encoding='hex', offset=0,
                                  body_sha256=sha(body)),
                      source_kind='first-party clean-room rebuild',
                      boundary_basis='Whole #115 .text FDE and three callers versus complete '
                                     'rustc 1.95.0 ThinLTO CGU16 STT_FUNC (same extent)',
                      evidence=str(P/'records.json'),
                      relocations=dict(path=str(P/'records.json'), pointer=['walk_relocations']))
        blobs[SHARD] = encode(dict(schema_version=1, windows=[window], evidence_sha256={
            str(P/'walk.hex'): sha(blobs[P/'walk.hex']),
            str(P/'records.json'): sha(blobs[P/'records.json'])}))
        for path, b in blobs.items():
            (W/path.name).write_bytes(b)
            print(sha(b), path)
        if '--compare' in sys.argv:
            for path, b in blobs.items():
                check(path.read_bytes() == b, str(path)+' drift')
            print('all retained outputs agree')
        elif '--write' in sys.argv:
            for path, b in blobs.items():
                path.write_bytes(b)
            print('retained outputs written')


def walk_only(objects):
    """Return the walk STT_FUNC alone; the four-unit build inlines the helpers."""
    import io
    from elftools.elf.elffile import ELFFile
    hits = []
    for path, blob in objects.items():
        elf = ELFFile(io.BytesIO(blob))
        tab = elf.get_section_by_name('.symtab')
        for s in tab.iter_symbols():
            if s['st_info']['type'] == 'STT_FUNC' and '4walk4walk' in s.name:
                text = elf.get_section(s['st_shndx'])
                check(s['st_value'] == 0 and text.data_size == s['st_size'], s.name)
                rels = [(r['r_offset'], r['r_info_type'], r['r_addend'])
                        for r in elf.get_section_by_name('.rela'+text.name).iter_relocations()]
                hits.append((path, s.name, text.data(), rels))
    check(len(hits) == 1, 'one walk')
    return hits[0]


if __name__ == '__main__':
    main()
