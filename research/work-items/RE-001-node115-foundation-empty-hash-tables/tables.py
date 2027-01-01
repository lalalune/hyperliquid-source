"""Empty hashbrown tables (std HashMap/HashSet::new) that foundation code copies from .data.rel.ro.

Reads the #115 ELF as data (never runs it). For each address in targets.tsv (snapshot of open 'pointer and word' rows
of the foundation data closure whose single relocation points at the hashbrown empty control group) it checks:

  - the 32 file bytes are zero and equal the compiled HashMap::new empty table in RE-006-i3915-pointers/probe.bin
    (offset 464, 32 bytes, rustc 1.95.0);
  - the only dynamic relocation in the 32 bytes is R_X86_64_RELATIVE at +0, whose addend 0x450150 is the start of a
    registered 16-byte data window holding sixteen 0xff bytes (Group::static_empty);
  - the first foundation referrer reads the object with rip-relative operands at +0 and +16 (two 16-byte halves);
  - no other data window overlaps the 32 bytes.

  python3 tables.py [--write]    check (default) or rewrite records.json and the data-window shard
"""
import argparse, glob, hashlib, json, struct, sys
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-fde-component-ownership'))
import ownership  # noqa: E402

REL = HERE.relative_to(ROOT).as_posix()
SHARD = ROOT / 'research/data-windows/foundation-empty-hash-tables.json'
PROBE = 'research/work-items/RE-006-i3915-pointers/probe.bin'
PROBE_OFFSET = 464
EMPTY_GROUP = 0x450150
R_RELATIVE = 8


def sha(b):
    return hashlib.sha256(b).hexdigest()


def data_spans():
    index = json.loads((ROOT / 'research/data-windows.json').read_text())
    spans = []
    for f in [None] + index['shards']:
        if f is not None and ROOT / f == SHARD:
            continue
        doc = index if f is None else json.loads((ROOT / f).read_text())
        spans += [(w['address'], w['address'] + w['size'], w['id']) for w in doc.get('data_windows', [])
                  if w.get('target') == 'node115']
    return spans


def code_windows():
    out = dict()
    for f in sorted(glob.glob(str(ROOT / 'research/byte-windows/*.json'))):
        for w in json.loads(Path(f).read_text()).get('windows', []):
            if w.get('target') == 'node115':
                out[w['id']] = w
    return out


def witness(img, w, va):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    code = img.data[img.offset(w['start']):img.offset(w['end'])]
    hits = []
    for ins in md.disasm(code, w['start']):
        for op in ins.operands:
            if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                t = ins.address + ins.size + op.mem.disp
                if va <= t < va + 32:
                    hits.append(dict(site=hex(ins.address), target_offset=t - va,
                                     text='%s %s' % (ins.mnemonic, ins.op_str)))
    return hits


def build(img):
    probe = (ROOT / PROBE).read_bytes()[PROBE_OFFSET:PROBE_OFFSET + 32]
    spans, code = data_spans(), code_windows()
    group = [s for s in spans if s[0] == EMPTY_GROUP and s[1] == EMPTY_GROUP + 16]
    gbytes = img.data[img.offset(EMPTY_GROUP):img.offset(EMPTY_GROUP) + 16]
    if len(group) != 1 or gbytes != b'\xff' * 16:
        raise ValueError('empty control group 0x450150 is not a registered 16-byte all-0xff window')
    rows, refused = [], []
    for line in (HERE / 'targets.tsv').read_text().splitlines()[1:]:
        a, nref, first = line.split('\t')
        va = int(a, 16)
        node = img.data[img.offset(va):img.offset(va) + 32]
        dyn = dict((p - va, img.relative[p]) for p in range(va, va + 32) if p in img.relative)
        over = [s[2] for s in spans if s[0] < va + 32 and va < s[1]]
        hits = witness(img, code[first], va) if first in code else []
        offs = sorted(set(h['target_offset'] for h in hits))
        why = None
        if node != probe:
            why = 'bytes differ from probe'
        elif dyn != dict([(0, EMPTY_GROUP)]):
            why = 'dynamic relocations %s' % dyn
        elif over:
            why = 'overlaps %s' % over
        elif offs != [0, 16]:
            why = 'referrer reads offsets %s' % offs
        if why:
            refused.append([a, why])
            continue
        rows.append(dict(address=a, size=32, node_sha256=sha(node), source_sha256=sha(probe), raw_equal=True,
                         relocations=[dict(offset=0, width=8, kind=R_RELATIVE, addend=EMPTY_GROUP)],
                         foundation_referrers=int(nref), first_referrer=first, first_referrer_reads=hits))
    return rows, refused, sha(probe), group[0][2]


def shard(rows, group_id):
    out = []
    for i, r in enumerate(rows):
        out.append(dict(
            id='node115-fdc-empty-hash-table-%s' % r['address'][2:], target='node115', component='foundation',
            dependency='rust-std',
            label='std::collections::HashMap/HashSet empty hashbrown table (ctrl -> Group::static_empty %s, '
                  'bucket_mask 0, growth_left 0, items 0) at %s' % (hex(EMPTY_GROUP), r['address']),
            section='.data.rel.ro', address=int(r['address'], 16), size=32, target_body_sha256=r['node_sha256'],
            source=dict(path=PROBE, encoding='binary', offset=PROBE_OFFSET, length=32, body_sha256=r['source_sha256']),
            source_kind='Rust 1.95.0 HashMap::new empty table compiled in RE-006-i3915-pointers; the ctrl word is a '
                        'zero-filled R_X86_64_RELATIVE whose addend comes from the #115 .rela.dyn',
            boundary_basis='two 16-byte rip-relative reads (+0, +16) of one 32-byte empty table by foundation '
                           'code %s; ctrl points at registered window %s' % (r['first_referrer'], group_id),
            evidence=REL + '/records.json',
            relocations=dict(path=REL + '/records.json', pointer=['tables', i, 'relocations'])))
    return dict(schema_version=1, windows=[], data_windows=out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    img = ownership.Image(ownership.TARGET.read_bytes())
    rows, refused, psha, gid = build(img)
    text = json.dumps(dict(target_sha256=ownership.SHA, issue=3906, probe=PROBE, probe_offset=PROBE_OFFSET,
                           probe_sha256=psha, empty_group_window=gid, tables=rows, refused=refused), indent=1, sort_keys=True) + '\n'
    doc = json.dumps(shard(rows, gid), indent=1, sort_keys=True) + '\n'
    if args.write:
        (HERE / 'records.json').write_text(text)
        SHARD.write_text(doc)
    if (HERE / 'records.json').read_text() != text:
        raise ValueError('records.json differs from the recomputation')
    if SHARD.read_text() != doc:
        raise ValueError('data-window shard differs from the recomputation')
    print('target', ownership.SHA)
    print('probe', PROBE, PROBE_OFFSET, psha)
    print('empty group window', gid)
    for r in rows:
        print(r['address'], 'raw_equal', r['raw_equal'], 'reloc +0 ->', hex(EMPTY_GROUP), 'referrers', r['foundation_referrers'],
              'first', r['first_referrer'], 'reads', ' | '.join('%s +%d %s' % (h['site'], h['target_offset'], h['text'])
                                                               for h in r['first_referrer_reads']))
    for a, why in refused:
        print('refused', a, why)
    print('tables', len(rows), 'bytes', 32 * len(rows), 'refused', len(refused))


if __name__ == '__main__':
    main()
