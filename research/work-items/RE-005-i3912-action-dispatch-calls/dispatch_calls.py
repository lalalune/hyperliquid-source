"""RE-005 #3912. Predict Action PLT32 fields from disjoint serializer FDEs."""
import argparse
from bisect import bisect_right
from collections import defaultdict
import copy
import json
from pathlib import Path
import re
import struct
import sys

import capstone
import numpy as np

HERE = Path(__file__).resolve().parent
DATA = HERE.with_name('RE-005-i3912-action-dispatch-data')
sys.path.insert(0, str(DATA))
import dispatch_data as data
from dispatch_data import need, sha

WRITE = '_ZN3rmp6encode3str9write_str'
STRUCT = '16serialize_struct'
MULTI = '..multi_sig..MultiSigAction$GT$9serialize'
PAYLOAD = '..types..MultiSigPayload$GT$9serialize'


def arm_calls(body, fields, arms):
    ordered = sorted(arms)
    sites = {}
    for f in fields:
        if f['kind'] == 4:
            off = f['offset']
            need(off > ordered[0] and body[off-1] == 0xe8, 'expected direct call')
            idx = arms.index(ordered[bisect_right(ordered, off)-1])
            need(idx not in sites, 'two calls in one arm')
            sites[idx] = off
    need(len(sites) in (90, 92), 'arm count')
    return sites


def audited_serializers():
    """Recover the exact compiler population used to choose the original 678 sites."""
    audit = HERE.with_name('RE-005-node115-reuse-callee-audit')
    snapshot = json.loads((audit/'snapshot/first-serializer-record.json').read_bytes())
    need(snapshot['target_sha256'] == data.SHA, 'serializer archive target')
    rows = [dict(start=r['start'], end=r['end'], basis=r['basis'], **snapshot['sources'][r['source']])
            for r in snapshot['records']]
    need(sha(json.dumps(rows, sort_keys=True, separators=(',', ':')).encode()) ==
         'a53f5628afaa1306341be345bef20a07794ec72f70fcee890bdb896fbb00cbf1', 'audited serializer records')
    return rows


def compiler():
    """Index by the symbols in the Rust Action objects. No child addresses."""
    names = data.schema()
    inputs, order = data.compiler_inputs(names)
    sites = {}
    for start, (body, fields) in inputs.items():
        _, arms, _ = data.layout(body, fields, names, order)
        sites[start] = arm_calls(body, fields, arms)
    archive = (data.ALT/'bodies.bin').read_bytes()
    rows = audited_serializers()
    symbols = {}
    for row in rows:
        if row['start'] not in data.SOURCES[data.ALT][2]:
            continue
        refs = {f['offset']: ref for f, ref in zip(row['relocations'], row['refers'], strict=True)}
        for i, off in sites[row['start']].items():
            kind, name = refs[off]
            need(kind == 'symbol' and symbols.setdefault(i, name) == name, 'arm symbol')
    need(len(symbols) == data.COUNT, 'missing arm symbol')
    wanted = set(symbols.values())
    templates = {}
    for r in rows:
        symbol = r['symbol']
        if symbol not in wanted and not symbol.endswith(PAYLOAD):
            continue
        pos = r['source_offset']
        body = archive[pos:pos+r['end']-r['start']]
        need(sha(body) == r['source_body_sha256'], 'archive digest')
        pairs = list(zip(r['relocations'], r['refers'], strict=True))
        # Nested enums may also occur untagged. Do not infer the tagged
        # version from their inner jump table and shared encoder alone.
        if not pairs or pairs[0][1][0] == 'table':
            continue
        keys = {bytes.fromhex(v) for f, (role, v) in pairs if role == 'bytes'}
        generic = symbol.endswith('21serialize_unit_struct') and len(body)-4*len(pairs) >= 128
        if not generic and sum(len(k) for k in keys if re.fullmatch(rb'[A-Za-z_]\w*', k)) < 2:
            continue
        for f, _ in pairs:
            off = f['offset']
            need(f['kind'] in (2, 4, 9) and f['addend'] == -4 and f['width'] == 4
                 and body[off:off+4] == bytes(4), 'compiler relocation')
        key = (symbol, r['source_body_sha256'])
        need(templates.setdefault(key, (body, pairs)) == (body, pairs), 'conflicting compiler records')
    return inputs, sites, symbols, templates


def redact(image, inputs, fill):
    redacted = copy.copy(image)
    blob = bytearray(image.blob)
    for start, (body, _) in inputs.items():
        need(image.exact_fde(start) == (start, start+len(body)), 'dispatcher extent')
        p = image.offset(start)
        blob[p:p+len(body)] = bytes([fill])*len(body)
    redacted.blob = blob
    return redacted


def match(image, start, body, pairs):
    """Check all fixed bytes, then validate keys and internal switch tables."""
    pos = image.offset(start)
    raw = image.blob[pos:pos+len(body)]
    if raw[:8] != body[:8] and pairs[0][0]['offset'] >= 8:
        return None
    cursor = 0
    for f, _ in pairs:
        off = f['offset']
        need(cursor <= off <= len(body)-4, 'field order')
        if body[cursor:off] != raw[cursor:off]:
            return None
        cursor = off+4
    if raw[cursor:] != body[cursor:]:
        return None
    edges = []
    section = image.named['.rodata']
    for f, (role, value) in pairs:
        off = f['offset']
        dest = start+off+4+struct.unpack_from('<i', raw, off)[0]
        if role in ('bytes', 'table'):
            size = len(value)//2 if role == 'bytes' else 4*len(value)
            at = dest-section['address']
            if not 0 <= at <= section['size']-size:
                return None
            p = section['offset']+at
            actual = image.blob[p:p+size]
            if role == 'bytes':
                if actual.hex() != value:
                    return None
            elif [dest+n-start for n, in struct.iter_unpack('<i', actual)] != value:
                return None
        elif role == 'symbol' and f['kind'] == 4:
            need(raw[off-1] in (0xe8, 0xe9), 'branch field')
            edges.append((value, dest, off))
    return edges


def children(image, templates, held):
    sizes = defaultdict(list)
    for start, end in image.fde_ends.items():
        if start not in held:
            sizes[end-start].append(start)
    found = defaultdict(dict)
    for (symbol, digest), (body, pairs) in templates.items():
        for start in sizes[len(body)]:
            edges = match(image, start, body, pairs)
            if edges is not None:
                key = symbol, start
                found[key][digest] = edges
    return found


def ordered_edges(image, start):
    """Decode direct external E8/E9 edges, including tail-call adapters."""
    end = image.exact_fde(start)[1]
    pos = image.offset(start)
    raw = bytes(image.blob[pos:pos+end-start])
    result = []
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for pc, size, op, _ in md.disasm_lite(raw, start):
        if size == 5 and op in ('call', 'jmp') and raw[pc-start] in (0xe8, 0xe9):
            dest = pc+5+struct.unpack_from('<i', raw, pc-start+1)[0]
            if dest in image.fde_ends and dest != start:
                result.append(dest)
    return result


def branches(image, start):
    return set(ordered_edges(image, start))


def incoming(image, parents):
    """Use byte patterns only to select candidates, then decode from the FDE start."""
    base, raw = image.text_bytes()
    offsets = np.flatnonzero(np.frombuffer(raw, 'u1')[:-4] == 0xe8)
    rel = np.ndarray(len(raw)-3, '<i4', buffer=raw, strides=(1,))
    targets = base+offsets+5+rel[offsets+1]
    hits = defaultdict(set)
    for off in offsets[np.isin(targets, list(parents))]:
        try:
            start, _ = image.fde(base+int(off))
        except data.model.EvidenceError:
            continue
        if start not in parents:
            for dispatcher in branches(image, start) & parents:
                hits[dispatcher].add(start)
    return hits


def json_paths(image, matches, parents):
    """MultiSigAction -> MultiSigPayload -> Action, optionally via map adapters."""
    payloads = {start for name, start in matches if name.endswith(PAYLOAD)}
    paths = defaultdict(list)

    def paths_to(source, targets, edges):
        for symbol, dest, _ in edges:
            if dest in targets:
                yield [source, dest]
            elif symbol.endswith('15serialize_entry'):
                for target in sorted(branches(image, dest) & targets):
                    yield [source, dest, target]

    for (name, start), copies in matches.items():
        if not name.endswith(MULTI):
            continue
        for edges in copies.values():
            anchors = {v for sym, v, _ in edges if sym.endswith(STRUCT)}
            if len(anchors) != 1:
                continue
            for first in paths_to(start, payloads, edges):
                for (key, address), variants in matches.items():
                    if address != first[-1] or not key.endswith(PAYLOAD):
                        continue
                    for nested in variants.values():
                        for second in paths_to(address, parents, nested):
                            paths[second[-1]].append((next(iter(anchors)), first+second[1:]))
    return paths


def families(image, sites, matches):
    parents = set(sites)
    paths = json_paths(image, matches, parents)
    writers = {v for copies in matches.values() for edges in copies.values()
               for sym, v, _ in edges if sym == WRITE}
    callers = incoming(image, parents)
    result = {}
    for start, arms in sites.items():
        if len(arms) == 92:
            need(len(paths[start]) == 1, f'MultiSig path {start:#x} {paths[start]}')
            anchor, route = paths[start][0]
            result[start] = dict(role=STRUCT, anchor=anchor, recursive_path=route)
        else:
            witnesses = defaultdict(list)
            for caller in sorted(callers[start]):
                for writer in branches(image, caller) & writers:
                    witnesses[writer].append(caller)
            need(len(witnesses) == 1, f'string family {start:#x} {witnesses}')
            anchor, sources = next(iter(witnesses.items()))
            need(len(sources) >= 2, 'single caller')
            result[start] = dict(role=WRITE, anchor=anchor, callers=sources)
    need(len({x['anchor'] for x in result.values()}) == len(result), 'shared anchor')
    return result


def classify(image, families, matches):
    """Which family does the child serializer serve? Fail closed on disagreement."""
    writers = {f['anchor']: s for s, f in families.items() if f['role'] == WRITE}
    tagged = {f['anchor']: s for s, f in families.items() if f['role'] == STRUCT}
    first = {ordered_edges(image, p)[0]: s for p, s in tagged.items()}
    need(len(first) == len(tagged), 'shared JSON helper')
    cache = {}

    def helper(addr):
        if addr not in cache:
            chain = ordered_edges(image, addr)
            need(chain, 'empty tagged serializer')
            identified = next((w for w in chain if w in writers), None)
            if identified is not None:
                cache[addr] = writers[identified], identified
            elif chain[0] in first:
                cache[addr] = first[chain[0]], chain[0]
            else:
                cache[addr] = None, None
        return cache[addr]

    # The unit serializer shares its first callee with the tagged enum
    # helper. Reject collisions even when the underlying writer is unique.
    unit = defaultdict(set)
    for copies in matches.values():
        for edges in copies.values():
            for name, dest, _ in edges:
                if name.endswith('24serialize_struct_variant'):
                    parent, _ = helper(dest)
                    if parent is not None:
                        unit[ordered_edges(image, dest)[0]].add((parent, dest))
    choices = defaultdict(dict)
    for (symbol, start), copies in matches.items():
        evidence = defaultdict(list)
        for digest, edges in copies.items():
            for name, dest, off in edges:
                if name == WRITE and dest in writers:
                    parent, bridge, kind = writers[dest], None, 'string'
                elif name.endswith(STRUCT) and dest in tagged:
                    parent, bridge, kind = tagged[dest], None, 'struct'
                elif name.endswith((STRUCT, '24serialize_struct_variant')):
                    parent, bridge = helper(dest)
                    kind = 'via-struct' if name.endswith(STRUCT) else 'via-variant'
                else:
                    continue
                if parent is not None:
                    evidence[parent].append((kind, off, dest, bridge, digest))
        if symbol.endswith('21serialize_unit_struct'):
            first_call = ordered_edges(image, start)[0]
            if len(unit[first_call]) == 1:
                parent, peer = next(iter(unit[first_call]))
                for digest, edges in copies.items():
                    for _, dest, off in edges:
                        if dest == first_call:
                            evidence[parent].append(('unit', off, dest, peer, digest))
                            break
        if len(evidence) == 1:
            parent, proofs = next(iter(evidence.items()))
            choices[parent, symbol][start] = min(proofs)
    return choices


def key_run(image, start):
    """Find the three consecutive MultiSigPayload string references in code order."""
    size = image.exact_fde(start)[1]-start
    pos = image.offset(start)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    section = image.named['.rodata']
    keys = (b'multiSigUser', b'outerSigner', b'action')
    addresses = []
    for insn in md.disasm(bytes(image.blob[pos:pos+size]), start):
        if insn.mnemonic != 'lea' or insn.operands[1].mem.base != capstone.x86.X86_REG_RIP:
            continue
        dest = insn.address+insn.size+insn.disp
        if not section['address'] <= dest < section['address']+section['size']:
            continue
        p = image.offset(dest)
        if image.blob[p:p+len(keys[len(addresses)])] == keys[len(addresses)]:
            addresses.append(dest)
            if len(addresses) == len(keys):
                need(addresses == [addresses[0], addresses[0]+12, addresses[0]+23], 'payload key order')
                return addresses
    return []


def recursive_payloads(image, families):
    """Distinguish the tagged wrapper from an untagged caller of the same payload."""
    other = HERE.with_name('RE-005-i3912-multisig-rmp-link')
    tagged = HERE.with_name('RE-005-i3912-multisig-tagged-rmp')
    obj = json.loads((other/'objects.json').read_bytes())['tagged']
    body = (tagged/'rebuilt.bin').read_bytes()
    need(sha(body) == obj['body_sha256'], 'tagged compiler digest')
    found, nested_by_start = {}, {}
    for start, family in families.items():
        if family['role'] != WRITE:
            continue
        runs = [(c, keys) for c in family['callers'] if (keys := key_run(image, c))]
        need(len(runs) == 1, 'ambiguous recursive payload')
        nested_by_start[start] = runs[0]
    parents = incoming(image, {nested for nested, _ in nested_by_start.values()})
    for start, (nested, keys) in nested_by_start.items():
        family = families[start]
        # A recursive serializer with no other E8 caller outside the
        # redactions is consistent with the inline payload layout.
        callers = parents[nested]
        outer = nested
        if callers:
            viable = []
            for candidate in sorted(callers):
                if image.exact_fde(candidate)[1]-candidate != len(body):
                    continue
                pos = image.offset(candidate)
                actual = image.blob[pos:pos+len(body)]
                if data.compare(body, actual, obj['fields'])['relocation_qualified']:
                    viable.append(candidate)
            need(len(viable) == 1, 'tagged MultiSig wrapper')
            outer = viable[0]
        family.update(payload=nested, keys=keys, outer=outer, payload_callers=sorted(callers))
        found[start] = outer
    return found


def predict(image, inputs, sites, symbols, templates):
    matches = children(image, templates, inputs)
    anchors = families(image, sites, matches)
    choices = classify(image, anchors, matches)
    recursive = recursive_payloads(image, anchors)
    results = {}
    for start, arms in sites.items():
        results[start] = []
        for index, off in sorted(arms.items(), key=lambda x: x[1]):
            symbol = symbols[index]
            candidates = dict(choices[start, symbol])
            if symbol.endswith(MULTI) and start in recursive:
                candidates.setdefault(recursive[start], ('payload', None, None, None, None))
            proofs = [dict(address=addr, kind=kind, offset=field, callee=dest, peer=peer, compiler=digest)
                      for addr, (kind, field, dest, peer, digest) in sorted(candidates.items())]
            results[start].append(dict(index=index, offset=off, candidates=proofs))
    return len(matches), anchors, results


def link(start, source, fields, predictions):
    """Apply singleton candidates only. The target is not an input."""
    code = bytearray(source)
    live = {f['offset'] for f in fields}
    placed = {}
    seen = set()
    for arm in predictions:
        off = arm['offset']
        need(off not in seen and 0 < off <= len(code)-4 and code[off-1] == 0xe8, 'call site')
        seen.add(off)
        if len(arm['candidates']) != 1:
            continue
        dest = arm['candidates'][0]['address']
        value = struct.pack('<i', dest-(start+off+4))
        if off in live:
            need(code[off:off+4] == bytes(4), 'call already linked')
            code[off:off+4] = value
            placed[off] = dest
        else:
            need(code[off:off+4] == value, 'prior call disagreement')
    need(live <= seen and all(f['kind'] == 4 for f in fields), 'PLT32 inventory')
    return bytes(code), [f for f in fields if f['offset'] not in placed], placed


def analyze(image):
    inputs, sites, symbols, templates = compiler()
    first = predict(redact(image, inputs, 0), inputs, sites, symbols, templates)
    second = predict(redact(image, inputs, 255), inputs, sites, symbols, templates)
    need(first == second, 'redaction changed the solution')
    matches, anchors, predictions = first
    # Only now read the old links and the eleven unredacted functions.
    prior, old, _ = data.analyze(image)
    rows = []
    archive = bytearray()
    lines = ['dispatcher\tarm\tfield\tstatus\tbasis\tdestinations']
    for row in prior['records']:
        start, end, pos = row['start'], row['end'], row['source_offset']
        source = old[pos:pos+end-start]
        fields = row['relocations']
        need(sha(source) == row['source_body_sha256'], 'prior digest')
        need(all(f in inputs[start][1] for f in fields), 'compiler fields')
        arms = predictions[start]
        code, keep, placed = link(start, source, fields, arms)
        offset = image.offset(start)
        target = image.blob[offset:offset+len(code)]
        before = data.compare(source, target, fields)
        after = data.compare(code, target, keep)
        need(before == row['after'], 'prior comparison')
        need(after['relocation_qualified'] and after['raw_equal_bytes'] > before['raw_equal_bytes'],
             f'placement mismatch at {start:#x}')
        for off, dest in placed.items():
            need(struct.pack('<i', dest+8-(start+off+4)) != target[off:off+4], 'shift accepted')
        for arm in arms:
            off, choices = arm['offset'], arm['candidates']
            if len(choices) == 1:
                status = 'new' if off in placed else 'prior'
            else:
                status = 'ambiguous' if choices else 'unresolved'
            reasons = ','.join(x['kind'] for x in choices) or '-'
            values = ','.join(hex(x['address']) for x in choices) or '-'
            lines.append(f"{start:#x}\t{arm['index']}\t{off}\t{status}\t{reasons}\t{values}")
        rows.append(dict(start=start, end=end, source_offset=len(archive),
                         source_body_sha256=sha(code), target_body_sha256=sha(target),
                         prior_sha256=sha(source), placed=len(placed), shifted_rejected=len(placed),
                         family=anchors[start], arms=arms, relocations=keep, before=before, after=after))
        archive.extend(code)
    report = dict(target_sha256=data.SHA, redactions=[0, 255], templates=len(templates),
                  child_matches=matches, arm_symbols=[symbols[i] for i in range(data.COUNT)], records=rows)
    return report, bytes(archive), '\n'.join(lines)+'\n'


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    report, blob, text = analyze(data.model.load_image(data.NODE, data.SHA))
    for name, contents in data.render(report, blob, text).items():
        if args.write:
            (HERE/name).write_text(contents)
        need((HERE/name).read_text() == contents, 'drift in '+name)
    print('node115', data.SHA)
    print(report['templates'], 'Rust templates,', report['child_matches'], 'symbol/FDE matches')
    rows = report['records']
    for row in rows:
        print(hex(row['start']), row['placed'], 'new,', len(row['relocations']), 'unresolved,',
              row['before']['raw_equal_bytes'], '->', row['after']['raw_equal_bytes'], 'raw')
    print(len(rows), 'FDEs,', len(blob), 'bytes, fills 00 and FF agree,',
          sum(r['placed'] for r in rows), 'new PLT32,',
          sum(r['shifted_rejected'] for r in rows), 'shifts rejected')
    print(sum(r['before']['raw_equal_bytes'] for r in rows), '->',
          sum(r['after']['raw_equal_bytes'] for r in rows), 'raw equal,',
          sum(len(r['relocations']) for r in rows), 'remaining PLT32')
