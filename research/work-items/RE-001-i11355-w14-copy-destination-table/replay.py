#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline #115 copy/source audit. Never executes the target or writes a registry."""
import argparse
import collections
import functools
import gzip
import hashlib
import json
import platform
import subprocess
import sys
from pathlib import Path

import capstone
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_CALL, CS_GRP_JUMP
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
from fde_extents import eh_frame_records
from byte_progress import compare

DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
REV = '55710c1d70090f32f07ae1040f0c28e1297a34e4'
BIN = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
sha = lambda b: hashlib.sha256(b).hexdigest()
if not (sha(BIN) == DIGEST):
    raise AssertionError()
SECS = sections(BIN)
TEXT = next(s for s in SECS if s['name'] == '.text')
_, FDES = eh_frame_records(BIN, SECS)
FDE = {r['start']: r['end'] for r in FDES if TEXT['address'] <= r['start'] < r['end'] <= TEXT['address'] + TEXT['size']}
MD = Cs(CS_ARCH_X86, CS_MODE_64)
MD.detail = True

@functools.lru_cache(maxsize=64)
def git_bytes(path):
    return subprocess.check_output(['git', 'show', REV + ':' + path], cwd=ROOT)

@functools.lru_cache(maxsize=32)
def git_json(path):
    return json.loads(git_bytes(path))


def body(start, end):
    offset = TEXT['offset'] + start - TEXT['address']
    if not (TEXT['address'] <= start < end <= TEXT['address'] + TEXT['size']):
        raise AssertionError()
    return BIN[offset:offset + end-start]


def decode(start, end, override=None, full=False):
    """Mask only decoded rel32 and RIP disp32; retain rel8, immediates and opcodes."""
    b = body(start, end) if override is None else override
    norm = bytearray(b)
    edges = []
    consumed = 0
    instructions = (((i.address, i.size, i.mnemonic, i.op_str, i) for i in MD.disasm(b, start)) if full
                    else ((a, n, m, o, None) for a, n, m, o in MD.disasm_lite(b, start)))
    for address, size, mnemonic, operands, detailed in instructions:
        consumed += size
        name = mnemonic.split()[-1]
        if name == 'xbegin' or 'eip' in operands:
            return None  # unsupported address/control encoding: fail closed
        if not full and not (name.startswith('j') or name.startswith('loop') or name == 'call' or 'rip' in operands):
            continue
        offset = address-start
        i = detailed if detailed is not None else next(MD.disasm(b[offset:offset+size], address, 1))
        is_branch = i.group(CS_GRP_CALL) or i.group(CS_GRP_JUMP) or name.startswith('loop')
        if is_branch and i.operands and i.operands[0].type == X86_OP_IMM:
            # Short branches are checked too, but are not normalization masks.
            n = i.imm_size
            if n not in (1, 4):
                return None
            off = offset+i.imm_offset
            edges.append((off, n, 'branch', i.operands[0].imm, i.address+i.size, i.bytes.hex()))
            if n == 4:
                norm[off:off+n] = bytes(n)
        for op in i.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                if i.disp_size != 4:
                    return None
                off = offset+i.disp_offset
                edges.append((off, 4, 'rip', i.address+i.size+op.mem.disp, i.address+i.size, i.bytes.hex()))
                norm[off:off+4] = bytes(4)
    if consumed != len(b):
        return None
    return sha(norm), edges


def registry():
    doc = git_json('research/byte-windows.json')
    rows = list(doc.get('windows', []))
    for path in doc['shards']:
        rows.extend(git_json(path)['windows'])
    return [r for r in rows if r['target'] == 'node115']


def destinations(a, b, n, ae, be):
    result = []
    if [(e[0], e[1], e[2]) for e in ae] != [(e[0], e[1], e[2]) for e in be]:
        return [], False
    for x, y in zip(ae, be):
        internal = (x[2] == 'branch' and a <= x[3] < a+n and b <= y[3] < b+n and x[3]-a == y[3]-b)
        status = 'same-address' if x[3] == y[3] else 'internal-branch-offset' if internal else 'different-destination'
        result.append(dict(offset=x[0], width=x[1], kind=x[2], copy_destination=x[3], source_destination=y[3],
                           copy_instruction_hex=x[5], source_instruction_hex=y[5], status=status))
    return result, all(r['status'] != 'different-destination' for r in result)


def discover():
    rows = registry()
    # Exclude ANY overlap with any registered window, including extent-mismatch.
    spans = sorted((r['start'], r['end']) for r in rows)
    merged = []
    for lo, hi in spans:
        if merged and lo <= merged[-1][1]:
            merged[-1][1] = max(hi, merged[-1][1])
        else:
            merged.append([lo, hi])
    source_by_start = collections.defaultdict(list)
    for r in rows:
        if FDE.get(r['start']) == r['end'] and r.get('comparison_mode') != 'extent-mismatch':
            source_by_start[r['start']].append(r)
    groups = collections.defaultdict(list)
    candidates = []
    skipped = 0
    j = 0
    for count, (s, e) in enumerate(sorted(FDE.items())):
        while j < len(merged) and merged[j][1] <= s:
            j += 1
        overlaps = j < len(merged) and merged[j][0] < e
        if s not in source_by_start and overlaps:
            continue
        d = decode(s, e)
        if d is None:
            skipped += 1
            continue
        h, edges = d
        key = (e-s, h)
        if s in source_by_start:
            groups[key].append((s, edges))
        elif not overlaps:
            candidates.append((s, e, h, edges))
        if count % 20000 == 0:
            print('scanned', count, 'FDEs', flush=True)
    selection = []
    for s, e, h, edges in candidates:
        options = groups.get((e-s, h), [])
        if not options:
            continue
        # Prefer exact destination agreement, then stable lowest source VA/id.
        options.sort(key=lambda opt: (not destinations(s, opt[0], e-s, edges, opt[1])[1], opt[0]))
        best = options[0][0]
        r = sorted(source_by_start[best], key=lambda x: x['id'])[0]
        selection.append(dict(copy=s, end=e, source_id=r['id'], source_start=best,
                              alternative_source_starts=len(options)))
    result = dict(target_sha256=DIGEST, registry_revision=REV, text_fde_count=len(FDE),
                  registered_window_count=len(rows), registered_full_fde_starts=len(source_by_start),
                  unregistered_decodable_fdes=len(candidates), decode_failures=skipped, pairs=selection)
    (HERE/'selection.json').write_text(json.dumps(result, indent=2)+'\n')
    print('selected', len(selection), 'copy candidates', flush=True)


def referenced(ref):
    if not ref:
        return []
    value = git_json(ref['path'])
    for key in ref['pointer']:
        value = value[key]
    return [value] if isinstance(value, dict) else value


def source_check(r, cb, sb, decoded):
    reasons = []
    src = r['source']
    raw = git_bytes(src['path'])
    data = bytes.fromhex(raw.decode()) if src.get('encoding') == 'hex' else raw
    n = r['end']-r['start']
    off = src.get('offset', 0)
    data = data[off:off+src.get('length', n)]
    if len(data) != n or sha(data) != src['body_sha256']:
        reasons.append('source-excerpt-digest-or-extent')
    if sha(sb) != r['target_body_sha256']:
        reasons.append('registered-target-digest')
    reference = r.get('relocations')
    relocs = referenced(reference)
    if reference and len(reference['pointer']) == 3 and reference['pointer'][0] == 'records' and reference['pointer'][2] == 'relocations':
        owner = git_json(reference['path'])
        for key in reference['pointer'][:2]:
            owner = owner[key]
        if not (owner.get('start') == r['start'] and owner.get('end') == r['end']
                and owner.get('source_offset') == src.get('offset', 0)
                and owner.get('source_body_sha256') == src['body_sha256']):
            reasons.append('relocation-record-owner-mismatch')
    records = []
    for rel in relocs:
        o = rel['offset']
        edge = next((x for x in decoded if x['offset'] == o and x['width'] == 4), None)
        rec = dict(relocation=rel, decoded_operand=edge is not None)
        if edge is None or rel.get('kind', rel.get('type')) not in (2, 4, 9, 41, 42) or rel.get('relaxation'):
            rec['status'] = 'unsupported-relocation-form'
            reasons.append(rec['status'])
        else:
            rec.update(copy_destination=edge['copy_destination'], source_destination=edge['source_destination'], status=edge['status'])
        records.append(rec)
    for name, b in [('registered', sb), ('copy', cb)]:
        try:
            if not compare(data, b, relocs)['relocation_qualified']:
                reasons.append(name+'-source-byte-comparison')
        except (ValueError, KeyError, TypeError) as exc:
            reasons.append(name+'-source-byte-comparison:'+str(exc))
    return records, sorted(set(reasons)), src


def audit():
    selection = json.loads((HERE/'selection.json').read_text())
    if not (selection['registry_revision'] == REV and selection['target_sha256'] == DIGEST):
        raise AssertionError()
    windows = {r['id']: r for r in registry()}
    records = []
    controls = collections.Counter()
    for item in selection['pairs']:
        s, e, b = item['copy'], item['end'], item['source_start']
        r = windows[item['source_id']]
        if not (r['start'] == b and r['end']-b == e-s and FDE[s] == e and FDE[b] == r['end']):
            raise AssertionError()
        cb, sb = body(s, e), body(b, r['end'])
        cd, sd = decode(s,e), decode(b,r['end'])
        if not (cd and sd):
            raise AssertionError()
        if not (decode(s,e,full=True) == cd and decode(b,r['end'],full=True) == sd):
            raise AssertionError('full decoder disagrees')
        controls['full_detail_decoder_agreement'] += 2
        sites, ok = destinations(s,b,e-s,cd[1],sd[1])
        reasons = [] if ok else ['different-decoded-destination']
        if cd[0] != sd[0]:
            reasons.append('normalized-bytes')
        rels, errors, src = source_check(r,cb,sb,sites)
        reasons += errors
        rec = dict(copy=s, end=e, source_window=r['id'], source_start=b,
                   component=r['component'], dependency=r.get('dependency'),
                   source=src, source_kind=r.get('source_kind'), source_evidence=r.get('evidence'),
                   copy_sha256=sha(cb), original_sha256=sha(sb), raw_target_pair_equal=cb==sb,
                   decision='reject' if reasons else 'accept', reasons=sorted(set(reasons)),
                   sites=sites, relocations=rels)
        records.append(rec)
        # Mutate a nonmasked byte; no target is executed or emitted.
        masked = {o+k for o,n,kind,*_ in cd[1] if n == 4 for k in range(n)}
        k = next((i for i in range(len(cb)) if i not in masked), None)
        if k is not None:
            bad = bytearray(cb); bad[k] ^= 0xff
            d = decode(s,e,bytes(bad))
            if not (d is None or d[0] != cd[0]):
                raise AssertionError()
            controls['opcode_corruption_rejected'] += 1
        if not reasons and any(edge[1] == 4 for edge in cd[1]):
            edge = next(edge for edge in cd[1] if edge[1] == 4)
            changed = bytearray(cb); changed[edge[0]] ^= 1
            mutated = decode(s,e,bytes(changed))
            if not (mutated and mutated[0] == cd[0]):
                raise AssertionError('control must survive masking')
            if not (not destinations(s,b,e-s,mutated[1],sd[1])[1]):
                raise AssertionError()
            controls['masked_displacement_corruption_rejected'] += 1
    accepted = [r for r in records if r['decision'] == 'accept']
    summary = dict(target_sha256=DIGEST, registry_revision=REV, pairs=len(records),
                   accepted=len(accepted), rejected=len(records)-len(accepted),
                   accepted_raw_target_pairs=sum(r['raw_target_pair_equal'] for r in accepted),
                   accepted_normalized_target_pairs=sum(not r['raw_target_pair_equal'] for r in accepted),
                   accepted_bytes=sum(r['end']-r['copy'] for r in accepted),
                   candidate_bytes=sum(r['end']-r['copy'] for r in records),
                   decoded_sites=sum(len(r['sites']) for r in records),
                   relocation_rows=sum(len(r['relocations']) for r in records),
                   accepted_by_attribution=dict(collections.Counter(r['dependency'] or r['component'] for r in accepted)),
                   rejection_reasons=dict(collections.Counter(x for r in records for x in r['reasons'])),
                   controls=dict(controls))
    return dict(summary=summary, pairs=records)


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--discover', action='store_true', help='regenerate selection from all .text FDEs at pinned registry revision')
    p.add_argument('--record', action='store_true', help='record measurements inside this packet')
    args = p.parse_args()
    if args.discover:
        discover()
    if not args.record:
        versions = json.loads((HERE/'tools.json').read_text())
        if not (capstone.__version__ == versions['capstone']):
            raise AssertionError('decoder version drift')
        for filename in ('elf_index', 'fde_extents', 'byte_progress'):
            if not (sha((ROOT/'tools'/str(filename+'.py')).read_bytes()) == versions[filename+'_sha256']):
                raise AssertionError('parser/comparator drift')
    result = audit()
    index = ['copy\tsource_window\toriginal\tcomponent\tdependency\tdecision\tdecoded_sites\tdiffering_sites\trelocation_rows\treasons']
    for row in result['pairs']:
        index.append('\t'.join(map(str, [hex(row['copy']), row['source_window'], hex(row['source_start']),
                     row['component'], row['dependency'] or '', row['decision'], len(row['sites']),
                     sum(site['status'] == 'different-destination' for site in row['sites']),
                     len(row['relocations']), ';'.join(row['reasons']) or '-'])))
    index_text = '\n'.join(index)+'\n'
    if args.record:
        table = ''.join(json.dumps(row, separators=(',',':'))+'\n' for row in result['pairs']).encode()
        (HERE/'pairs.jsonl.gz.hex').write_text(gzip.compress(table, mtime=0).hex()+'\n')
        (HERE/'pairs.tsv').write_text(index_text)
        (HERE/'measurements.json').write_text(json.dumps(result['summary'], indent=2)+'\n')
        versions = dict(python=platform.python_version(), capstone=capstone.__version__, platform=platform.platform(),
                        objdump=subprocess.check_output(['objdump','--version'], text=True).splitlines()[0],
                        elf_index_sha256=sha((ROOT/'tools/elf_index.py').read_bytes()),
                        fde_extents_sha256=sha((ROOT/'tools/fde_extents.py').read_bytes()),
                        byte_progress_sha256=sha((ROOT/'tools/byte_progress.py').read_bytes()))
        (HERE/'tools.json').write_text(json.dumps(versions, indent=2)+'\n')
    else:
        expected = [json.loads(l) for l in gzip.decompress(bytes.fromhex((HERE/'pairs.jsonl.gz.hex').read_text())).splitlines()]
        if not ((HERE/'pairs.tsv').read_text() == index_text):
            raise AssertionError('TSV index drift')
        if not (result['pairs'] == expected):
            raise AssertionError('pair table drift')
        if not (result['summary'] == json.loads((HERE/'measurements.json').read_text())):
            raise AssertionError('summary drift')
    print(json.dumps(result['summary'], indent=2))

if __name__ == '__main__':
    main()
