"""Register unregistered node #115 FDEs whose complete bodies repeat a registered foundation window.

Static only: reads the authenticated ELF, its .eh_frame FDE index and the byte registry. A candidate
must be one complete FDE, overlap no registered window, have the canonical window's length, compare
relocation-qualified against the canonical window's own pinned compiler bytes and relocation records,
and resolve every relocation field into the same ELF section as the canonical target does (PLT32/PC32
.text destinations must also be FDE starts). Captured binaries are never executed.
"""
import bisect, collections, csv, hashlib, json, struct, sys
from pathlib import Path
sys.path.insert(0, 'tools')
from byte_progress import compare, load_registry
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, x86

PACKET = Path('research/work-items/RE-001-node115-foundation-fde-twins')
ELF = 'artifacts/node/115/hl-node'
DEP = '--dependency' in sys.argv  # public-library canonicals owned by other components, lower .text half only
COMP = '--component' in sys.argv  # first-party canonicals (no dependency tag) of components other than foundation, lower .text half only
assert not (DEP and COMP)
PREFIX = 'node115-fde-deptwin-' if DEP else 'node115-fde-comptwin-' if COMP else 'node115-fde-twin-'
HOLD = PACKET / 'windows-component-promoted-hold.json'  # rule (h) failing twins kept only because another packet promoted them
RECORDS = PACKET / ('windows-dependency.json' if DEP else 'windows-component.json' if COMP else 'windows.json')
SHARD = ('research/byte-windows/fde-twins-dependency.json' if DEP else 'research/byte-windows/fde-twins-component.json' if COMP
         else 'research/byte-windows/fde-twins-foundation.json')
UPPER_HALF = 0x3c04e80  # midpoint of .text; FDEs at or above it belong to RE-001-node115-upper-twins
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
B = Path(ELF).read_bytes()
assert hashlib.sha256(B).hexdigest() == SHA
shoff, = struct.unpack_from('<Q', B, 40); shnum, shstr = struct.unpack_from('<HH', B, 60)
raw = [struct.unpack_from('<IIQQQQIIQQ', B, shoff + 64 * i) for i in range(shnum)]
names = raw[shstr][4]
SECS = []
for nm, typ, fl, addr, off, size, *_ in raw:
    if fl & 2 and addr:
        n = B[names + nm:B.index(0, names + nm)].decode()
        SECS.append((addr, addr + size, off, n, typ))
SECS.sort()
def section(va):
    for a, e, off, n, t in SECS:
        if a <= va < e: return n
def rd(va, n):
    for a, e, off, nm, t in SECS:
        if a <= va and va + n <= e and t != 8: return B[off + va - a: off + va - a + n]

reg = json.loads(Path('research/byte-windows.json').read_text(encoding="utf-8"))  # index: shards plus inline windows
node = [w for w in load_registry('.')['windows'] if w['target'] == 'node115' and not w['id'].startswith(PREFIX)]
canon_by_id = {w['id']: w for w in node}
iv = sorted((w['start'], w['end']) for w in node)
ivs = [s for s, e in iv]; ive = [e for s, e in iv]
def overlaps(s, e):
    i = bisect.bisect_left(ivs, e)
    return any(ive[j] > s for j in range(max(0, i - 64), i))
fdes = [(int(r['start_va'], 16), int(r['end_va'], 16)) for r in
        csv.DictReader(open('work/index/node-115-fde.tsv'), delimiter='\t')]
fde_starts = {s for s, e in fdes}
md = Cs(CS_ARCH_X86, CS_MODE_64); md.detail = True
def shape(va, n):
    b = bytearray(rd(va, n))
    for ins in md.disasm(bytes(b), va):
        o = ins.address - va
        if ins.disp_offset and ins.modrm and (ins.modrm & 0xc7) == 5:
            b[o + ins.disp_offset:o + ins.disp_offset + 4] = bytes(4)
        if (ins.group(x86.X86_GRP_CALL) or ins.group(x86.X86_GRP_JUMP)) and ins.imm_size == 4:
            b[o + ins.imm_offset:o + ins.imm_offset + 4] = bytes(4)
    return bytes(b)
cache = {}
def evidence(path):
    if path not in cache: cache[path] = Path(path).read_bytes()
    return cache[path]
def source_of(w):
    s = evidence(w['source']['path'])
    if w['source'].get('encoding') == 'hex': s = bytes.fromhex(s.decode('ascii'))
    b = w['source'].get('offset', 0)
    return s[b:b + w['source'].get('length', w['end'] - w['start'])]
def versions(w):
    """w and every earlier record of the same window (prior_candidate chain). A later link placement may
    promote a canonical row to linked bytes; twins reuse the archived compiler bytes of an earlier version."""
    out = [w]
    while 'prior_candidate' in w:
        prior = w['prior_candidate']
        if 'path' in prior:
            old = json.loads(evidence(prior['path']))
            for key in prior['pointer']: old = old[key]
        else:
            old = {k: v for k, v in w.items() if k != 'prior_candidate'} | prior
        if any(old.get(key) != w[key] for key in ('id', 'start', 'end', 'target_body_sha256')): break
        w = old; out.append(w)
    return out
def relocs_of(w):
    r = w.get('relocations')
    if not r: return []
    v = json.loads(evidence(r['path']))
    for k in r['pointer']: v = v[k]
    return [v] if isinstance(v, dict) else v
def destinations(va, relocs):
    out = []
    for r in relocs:
        if r.get('kind', r.get('type')) not in (2, 4, 9, 41, 42) or 'relaxation' in r: return None
        P = va + r['offset']; val, = struct.unpack('<i', rd(P, 4))
        S = P + val - r['addend']; out.append((r.get('kind', r.get('type')), section(S), S))
    return out

# AGENTS rule (h): twin callees, jump tables and .rodata literals must equal the canonical's. Since the
# 2026-12-17 audit follow-up (#3929) this applies to every component in --component mode (earlier only
# action-wire and abci); a component twin with any relocation field resolving elsewhere is rejected.
# FDEs whose owning component is named by another packet: rule (h) attribution goes to that owner, not to
# the canonical component a twin would inherit. RE-008-node115-consensus-identity-batch-17 names these
# drop_in_place::<Option<messages::L1Map<[u8; 32], ()>>> (consensus) and compared them without registering
# because earlier component twins held the extents.
LEFT_TO_OWNER = {0x2a9eec0: 'RE-008-node115-consensus-identity-batch-17', 0x2c8be50: 'RE-008-node115-consensus-identity-batch-17',
                 0x2ddf590: 'RE-008-node115-consensus-identity-batch-17'}
def STRICT(w):
    return COMP

PREV_CANON = set(r['canonical'] for r in json.loads(RECORDS.read_text(encoding="utf-8"))['records']) if COMP and RECORDS.exists() else set()
if "--reregister" not in sys.argv:
    def canonical(w):
        if DEP:
            return w['component'] != 'foundation' and w.get('dependency') and not w['id'].startswith('node115-fde-twin-')
        if COMP:
            if w['id'] in PREV_CANON:  # keep canonicals of existing records even if later re-tagged as dependency
                return True
            return (w.get('component') not in (None, 'foundation') and not w.get('dependency')
                    and 'twin' not in w['id'] and 'reused for an FDE twin' not in w.get('source_kind', ''))
        return w['component'] == 'foundation'
    found = [w for w in node if canonical(w) and w.get('comparison_mode', 'offset-aligned') == 'offset-aligned'
             and w['end'] - w['start'] >= 24]
    by_len = collections.defaultdict(list)
    for s, e in fdes:
        if s in LEFT_TO_OWNER: continue
        if not overlaps(s, e) and not ((DEP or COMP) and s >= UPPER_HALF): by_len[e - s].append(s)
    groups = collections.defaultdict(list)
    for w in found:
        n = w['end'] - w['start']
        if by_len.get(n): groups[(n, shape(w['start'], n))].append(w)
    records, rejected = [], collections.Counter()
    for (n, key), canon in sorted(groups.items(), key=lambda kv: kv[1][0]['start']):
        cands = [s for s in by_len[n] if shape(s, n) == key]
        for s in cands:
            target = rd(s, n); chosen = None
            for w in [v for c0 in canon for v in versions(c0)]:
                relocs = relocs_of(w)
                if any(r.get('kind', r.get('type')) in (19, 22, 23) or 'relaxation' in r for r in relocs):
                    rejected['tls-or-relaxed relocation'] += 1; continue
                try: res = compare(source_of(w), target, relocs)
                except ValueError: continue
                if not res['relocation_qualified']:
                    rejected['non-relocation byte difference'] += 1; continue
                mine, ref = destinations(s, relocs), destinations(w['start'], relocs)
                if mine is None or [x[:2] for x in mine] != [x[:2] for x in ref]:
                    rejected['relocation destination section differs'] += 1; continue
                if any(k in (2, 4) and sec == '.text' and S not in fde_starts for k, sec, S in mine):
                    rejected['text destination is not an FDE start'] += 1; continue
                if STRICT(w) and any(x[2] != y[2] for x, y in zip(mine, ref)):
                    rejected['strict component: relocation destination differs from canonical'] += 1; continue
                chosen = (w, res, mine, ref); break
            if not chosen: continue
            w, res, mine, ref = chosen
            records.append({'id': PREFIX + '%x' % s, 'start': s, 'end': s + n, 'canonical': w['id'], 'canonical_version': next(k for k, v in enumerate(versions(canon_by_id[w['id']])) if v['source'] == w['source']),
                            'canonical_start': w['start'],
                            'target_body_sha256': hashlib.sha256(target).hexdigest(),
                            'comparison': {k: res[k] for k in ('bytes', 'raw_equal_bytes', 'relocation_bytes',
                                           'non_relocation_bytes', 'equal_non_relocation_bytes', 'raw_equal', 'relocation_qualified')},
                            'relocation_destinations': [{'kind': k, 'section': sec, 'va': hex(S),
                                                         'canonical_va': hex(R[2]), 'same_destination': S == R[2]}
                                                        for (k, sec, S), R in zip(mine, ref)],
                            'source_offset': w['source'].get('offset', 0), 'source_body_sha256': w['source']['body_sha256'],
                            'relocations': relocs_of(w)})
            iv_new = (s, s + n); i = bisect.bisect_left(ivs, s); ivs.insert(i, s); ive.insert(i, s + n)
else:
    old = json.loads(RECORDS.read_text(encoding="utf-8"))
    live = {w["id"]: w for w in node}
    records, strict_dropped = [], 0
    for r in old["records"]:
        if overlaps(r["start"], r["end"]) or r["canonical"] not in live or live[r["canonical"]]["start"] != r["canonical_start"]: continue
        k = [i for i, v in enumerate(versions(live[r["canonical"]])) if v["source"]["body_sha256"] == r["source_body_sha256"]]
        if k and STRICT(live[r["canonical"]]) and not all(d["same_destination"] for d in r["relocation_destinations"]):
            strict_dropped += 1; continue
        if k: r["canonical_version"] = k[0]; records.append(r)
    rejected = collections.Counter(old["summary"]["rejected_candidate_trials"])
    rejected["dropped on reregister: overlap or changed canonical window"] += len(old["records"]) - len(records) - strict_dropped
    rejected["strict component: relocation destination differs from canonical"] += strict_dropped
records.sort(key=lambda r: r['start'])
summary = {'twins': len(records), 'bytes': sum(r['end'] - r['start'] for r in records),
           'raw_equal_bytes': sum(r['comparison']['raw_equal_bytes'] for r in records),
           'raw_equal_windows': sum(r['comparison']['raw_equal'] for r in records),
           'canonical_windows': len({r['canonical'] for r in records}),
           'relocation_fields': sum(len(r['relocation_destinations']) for r in records),
           'relocation_fields_same_destination_as_canonical': sum(d['same_destination'] for r in records for d in r['relocation_destinations']),
           'rejected_candidate_trials': dict(sorted(rejected.items()))}
out = {'schema_version': 1, 'work_item': 'RE-001', 'target': ELF, 'target_sha256': SHA,
       'fde_index': 'make fde-index (tools/fde_extents.py --release 115)', 'summary': summary, 'records': records,
       'captured_binary_executed': False}
RECORDS.write_text(json.dumps(out, indent=1) + '\n', encoding="utf-8")
if '--register' in sys.argv or '--reregister' in sys.argv:
    ev = str(RECORDS)
    reg['windows'] = [x for x in reg['windows'] if not x['id'].startswith(PREFIX)]
    keep = []
    for i, r in enumerate(records):
        c = versions(canon_by_id[r['canonical']])[r.get('canonical_version', 0)]
        w = {'id': r['id'], 'label': c['label'] + (' [FDE twin of %#x; every relocation destination equals the canonical one]' if COMP else ' [FDE twin of %#x; relocation destinations unverified]') % c['start'],
             'component': c['component']}
        if 'dependency' in c: w['dependency'] = c['dependency']
        w.update({'target': 'node115', 'start': r['start'], 'end': r['end'], 'target_body_sha256': r['target_body_sha256'],
                  'source': c['source'], 'source_kind': c.get('source_kind', '') + ' (reused for an FDE twin)',
                  'boundary_basis': 'Complete .eh_frame .text FDE whose full body compares relocation-qualified with the canonical window compiler bytes; relocation destinations resolve to the canonical sections',
                  'evidence': ev})
        if r['relocations']: w['relocations'] = {'path': ev, 'pointer': ['records', i, 'relocations']}
        keep.append(w)
    if COMP and Path(SHARD).exists():
        # Keep in-place promotions (prior_candidate) made by other packets, e.g. the RE-002 *-link placed bodies
        # of 1f24c4dd8b, which are under the placed-operand policy review. A promoted twin that the strict
        # rule (h) filter drops is not retired here: its pre-filter record moves to HOLD so the promotion
        # keeps a valid prior_candidate pointer until the owner decides on placed credit.
        prev = [w for w in json.loads(Path(SHARD).read_text(encoding="utf-8"))['windows'] if 'prior_candidate' in w]
        hold_doc = json.loads(HOLD.read_text(encoding="utf-8")) if HOLD.exists() else {'schema_version': 1, 'records': []}
        hold_ids = [r['id'] for r in hold_doc['records']]
        idx = dict((r['id'], i) for i, r in enumerate(records))
        pos = dict((w['id'], i) for i, w in enumerate(keep))
        for w in prev:
            pc = w['prior_candidate']
            if w['id'] in idx:
                where = (ev, idx[w['id']])
            elif w['id'] in hold_ids:
                where = (str(HOLD), hold_ids.index(w['id']))
            else:
                print('WARNING: promoted twin %s has no record; promotion dropped' % w['id']); continue
            if isinstance(pc.get('relocations'), dict) and 'pointer' in pc['relocations']:
                pc['relocations'] = {'path': where[0], 'pointer': ['records', where[1], 'relocations']}
            if 'evidence' in pc:
                pc['evidence'] = where[0]
            if w['id'] in pos:
                keep[pos[w['id']]] = w
            else:
                keep.append(w)
        keep.sort(key=lambda w: w['start'])
        if hold_ids:
            reg['evidence_sha256'][str(HOLD)] = hashlib.sha256(HOLD.read_bytes()).hexdigest()
    Path(SHARD).write_text(json.dumps({'schema_version': 1, 'windows': keep}, separators=(',', ':'), ensure_ascii=False) + '\n', encoding="utf-8")
    if SHARD not in reg['shards']: reg['shards'].append(SHARD)
    reg['evidence_sha256'][ev] = hashlib.sha256(RECORDS.read_bytes()).hexdigest()
    Path('research/byte-windows.json').write_text(json.dumps(reg, separators=(",", ":"), ensure_ascii=False) + '\n', encoding="utf-8")
print(json.dumps(summary, indent=1))
