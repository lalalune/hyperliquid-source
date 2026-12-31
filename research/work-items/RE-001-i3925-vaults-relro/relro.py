"""Vaults lane (issue 3925): .data.rel.ro input sections at PC32 references of the vaults harness builds.

Reuses the checks of RE-009-i3910-storage-relro (Build, check_slot, origin, describe, zero_fields) with the
six vaults harness builds of RE-001-i3925-vaults-rodata-literals/build.sh and the EXTRA builds of
build-extra.sh (both into the same output directory). A consumer is a compiled function
equal outside its relocation fields to any registered node #115 window; the section takes the component and
dependency tag of the first such consumer. Every R_X86_64_64 slot of the compiled section must sit where the
node has an R_X86_64_RELATIVE word whose addend holds the compiled slot target (a function body equal outside
its own relocation fields, or the same string bytes). All other bytes must be equal without mask.
"""
import argparse
from collections import Counter
import importlib.util
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
_spec = importlib.util.spec_from_file_location(
    'storage_relro_checks', HERE.with_name('RE-009-i3910-storage-relro') / 'relro.py')
S = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(S)
lit, bp, digest, require, scan, objects, literals = S.lit, S.bp, S.digest, S.require, S.scan, S.objects, S.literals
INDEX = S.INDEX
BUILDS = {k: k + '/x86_64-unknown-linux-gnu/release/deps' for k in ('b40', 'b41', 'b43', 'b44', 'b45', 'b46')}
EXTRA = (
    'RE-001-i3925-lower-subaccount-address-ser',
    'RE-001-i3925-p01-agent-time-inline',
    'RE-001-i3925-p01-delayed-owned-data',
    'RE-001-i3925-p01-enum-drop-glue',
    'RE-001-i3925-p01-perp-px-check',
    'RE-001-i3925-p01-tls-write',
    'RE-001-i3925-p01-unit-enum-json-2',
    'RE-001-i3925-p01-unit-enum-json',
    'RE-001-i3925-vaults-action-and-subaccount-serialize',
    'RE-001-i3925-vaults-btreeset-collect-seq',
    'RE-001-i3925-vaults-deposit-iterator',
    'RE-001-i3925-vaults-deposit-output-drop',
    'RE-001-i3925-vaults-deposit-shares-narrow',
    'RE-001-i3925-vaults-holding-value',
    'RE-001-i3925-vaults-mode-enum-json',
    'RE-001-i3925-vaults-perp-dex-state-json',
    'RE-001-i3925-vaults-subaccount-modify-cleanup',
    'RE-001-i3925-vaults-subaccount-modify-narrow',
    'RE-001-i3925-vaults-vault-drop-glue',
    'RE-001-i3925-vaults-vault-rmp-serialize',
    'RE-007-node115-vaults-identity-batch-2',
    'RE-007-node115-vaults-identity-batch-3',
    'RE-007-node115-vaults-identity-batch-4',
    'RE-007-node115-vaults-identity-batch-5',
    'RE-007-node115-vaults-identity-batch-6',
    'RE-007-node115-vaults-identity-batch-7',
    'RE-008-alt-vault-oracle-meta',
)
BUILDS.update({p: p + "/x86_64-unknown-linux-gnu/release/deps" for p in EXTRA})
REPORT = (HERE / 'records.json').relative_to(ROOT).as_posix()
SOURCE = (HERE / 'relro.bin').relative_to(ROOT).as_posix()
PREFIX = 'node115-vaults-relro-'


def compare(out):
    node = scan.Node()
    rel = node.relocations()
    wanted = lit.consumers(node, True)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    taken = bytearray(len(node.data))
    for r in bp.load_registry(ROOT, INDEX)["data_windows"]:
        if r["evidence"] != REPORT:
            taken[r["address"]:r["address"] + r["size"]] = b"\1" * r["size"]
    results, rejected = {}, {}
    for k, sub in BUILDS.items():
        folder = out / sub
        require(folder.is_dir(), k)
        build = S.Build(folder)
        for obj in build.objs:
            for _, (symbol, _, _, sec, value, length) in obj.funcs:
                if value or length != obj.secs[sec][4] or not S.zero_fields(obj, sec):
                    continue
                code = obj.body(sec)
                for f, owner, dep in wanted.get((length, code[0]), ()):
                    raw = node.read(f, length)
                    if not lit.matches(code, obj.rela(sec), raw):
                        continue
                    sites = None
                    for off, kind, si, add in obj.rela(sec):
                        hit = build.resolve(obj, si) if kind == 2 else None
                        if hit is None or not 0 < hit[2] < len(hit[0].secs):
                            continue
                        dobj, _, ro, val = hit
                        name, typ, _, _, n, _, align = dobj.secs[ro]
                        if not name.startswith(".data.rel.ro") or typ != 1:
                            continue
                        a = f + off + struct.unpack_from("<i", raw, off)[0] - val - add
                        if a in results or a % align or node.section(a) != ".data.rel.ro" \
                                or node.section(a + n - 1) != ".data.rel.ro":
                            continue
                        sites = sites if sites is not None else literals.rip_sites(cs, raw, f)
                        i = sites.get(off)
                        if i is None or i.address + i.size + i.disp != a + val + add + 4:
                            continue
                        body, slots, reason = bytearray(dobj.body(ro)), [], None
                        for o2, k2, s2, a2 in dobj.rela(ro):
                            word = rel.get(a + o2)
                            if k2 != 1 or word is None or word[0] != 8:
                                reason = "slot type"
                                break
                            what, label = S.check_slot(node, build, dobj, s2, a2, word[2])
                            if what is None:
                                reason = label
                                break
                            slots.append(dict(offset=o2, addend=word[2], kind=what, name=label))
                            body[o2:o2 + 8] = bytes(8)
                        if reason is None:
                            if 8 * len(slots) >= n:
                                reason = "only relocation bytes"
                            elif {x - a for x in rel if a <= x < a + n} != {s["offset"] for s in slots}:
                                reason = "slot set"
                            elif bytes(body) != node.read(a, n):
                                reason = "bytes"
                            elif any(taken[a:a + n]):
                                reason = "taken"
                        if reason:
                            rejected.setdefault(a, (n, hex(f), reason))
                            continue
                        tag = S.origin([s["name"] for s in slots])
                        results[a] = dict(va=hex(a), size=n, build=k, consumer=hex(f), component=owner, consumer_dependency=dep,
                                          dependency=tag or dep, section=name, instruction=hex(i.address),
                                          raw=i.bytes.hex(), field=off, symbol_offset=val, addend=add,
                                          slots=slots), bytes(body)
                        taken[a:a + n] = b"\1" * n
        print(k, "cumulative", len(results), sum(len(b) for _, b in results.values()))
    for a in sorted(set(rejected) - set(results)):
        n, f, reason = rejected[a]
        print("rejected", hex(a), n, f, reason)
    return results




def shard_path(component, dependency):
    owner = ('dep-' + dependency + '-' + component) if dependency else ('fp-' + component)
    return 'research/data-windows/' + owner + '-vaults-relro.json'


def register(results, write):
    rows, records, data = [], [], bytearray()
    for a, (r, body) in sorted(results.items()):
        r = dict(r, relocations=[dict(offset=s['offset'], width=8, kind=8, addend=s['addend']) for s in r['slots']])
        idx = len(records)
        records.append(r)
        n, h = len(body), digest(body)
        row = dict(id=PREFIX + format(a, 'x'), target='node115', component=r['component'],
                   label=S.describe(r, body) + ' read by ' + r['consumer'], section='.data.rel.ro', address=a,
                   size=n, target_body_sha256=h,
                   source=dict(path=SOURCE, encoding='binary', offset=len(data), length=n, body_sha256=h),
                   source_kind='rustc 1.95.0 .data.rel.ro input section of a vaults harness build; slot '
                               'addends are the node .rela.dyn values, each checked to hold the compiled slot target',
                   boundary_basis='Complete relocatable input section and PC32 reference from a compiled consumer',
                   evidence=REPORT, relocations=dict(path=REPORT, pointer=['sections', idx, 'relocations']))
        if r['dependency']:
            row['dependency'] = r['dependency']
        rows.append(row)
        data.extend(body)
    stats = dict(bytes=len(data), sections=len(rows), slots=sum(len(r['slots']) for r in records),
                 consumers=len({r['consumer'] for r in records}),
                 components=dict(sorted(Counter(r['component'] for r in records).items())),
                 dependencies=dict(sorted(Counter(r['dependency'] or '-' for r in records).items())))
    print('node #115', scan.SHA256)
    print(json.dumps(stats, sort_keys=True), digest(data))
    for r in records:
        print(r['va'], r['size'], r['consumer'], r['component'], r['dependency'],
              S.describe(r, results[int(r['va'], 16)][1]))
        for s in r['slots']:
            print('   slot', s['offset'], hex(s['addend']), s['kind'], s['name'][:90])
    report = (json.dumps(dict(target_sha256=scan.SHA256, builds=BUILDS, metrics=stats,
                              sections=records), indent=1, sort_keys=True) + chr(10)).encode()
    shards = {}
    for row in rows:
        shard = shards.setdefault(shard_path(row['component'], row.get('dependency')),
                                  dict(schema_version=1, windows=[], data_windows=[]))
        shard['data_windows'].append(row)
    index = json.loads((ROOT / INDEX).read_bytes(), object_pairs_hook=bp.unique_object)
    require(index['targets']['node115']['sha256'] == scan.SHA256, 'target')
    if write:
        (ROOT / SOURCE).write_bytes(data)
        (ROOT / REPORT).write_bytes(report)
        index['evidence_sha256'].update({SOURCE: digest(data), REPORT: digest(report)})
        for path, shard in sorted(shards.items()):
            (ROOT / path).write_text(json.dumps(shard, separators=(',', ':'), sort_keys=True) + chr(10))
            if path not in index.setdefault('shards', []):
                index['shards'].append(path)
        (ROOT / INDEX).write_text(json.dumps(index, indent=2, sort_keys=True) + chr(10))
    require((ROOT / SOURCE).read_bytes() == data and (ROOT / REPORT).read_bytes() == report
            and all(bp.load_registry(ROOT, p) == s and p in index['shards'] for p, s in shards.items()), 'replay')
    print('All', len(rows), 'sections equal outside their RELATIVE slots; every slot target checked.')


def verify():
    """Check records, bytes, slots and PC32 operands against the node without building."""
    node = scan.Node()
    rel = node.relocations()
    doc = json.loads((ROOT / REPORT).read_bytes())
    require(doc['target_sha256'] == scan.SHA256, 'target')
    data = (ROOT / SOURCE).read_bytes()
    index = json.loads((ROOT / INDEX).read_bytes())
    rows, others = {}, set()
    for path in index['shards']:
        for w in bp.load_registry(ROOT, path)['data_windows']:
            if path.endswith('-vaults-relro.json'):
                rows[w['id']] = w
            else:
                others.add((w['address'], w['size']))
    require(set(rows) <= {PREFIX + format(int(r['va'], 16), 'x') for r in doc['sections']}, 'rows')
    off = 0
    for r in doc['sections']:
        a, n = int(r['va'], 16), r['size']
        row = rows.get(PREFIX + format(a, 'x'))
        require(data[off:off + n] == node.read(a, n), r['va'])
        if row is None:  # another packet registered the same extent first
            require((a, n) in others, 'unregistered ' + r['va'])
        else:
            require(row['address'] == a and row['size'] == n, r['va'])
            require(row['component'] == r['component'] and row.get('dependency') == r['dependency'], 'owner ' + r['va'])
        require({x - a for x in rel if a <= x < a + n} == {s['offset'] for s in r['slots']}, 'slots ' + r['va'])
        for s in r['slots']:
            require(rel[a + s['offset']][0] == 8 and rel[a + s['offset']][2] == s['addend'], 'addend ' + r['va'])
            if s['kind'] == 'string':
                text = s['name'].encode('latin-1')
                require(node.read(s['addend'], len(text)) == text, 'string ' + r['va'])
        ins, raw = int(r['instruction'], 16), bytes.fromhex(r['raw'])
        require(node.read(ins, len(raw)) == raw, 'instruction ' + r['instruction'])
        disp = struct.unpack_from('<i', raw, len(raw) - 4)[0]
        require(ins + len(raw) + disp == a + r['symbol_offset'] + r['addend'] + 4, 'pc32 ' + r['va'])
        off += n
    require(off == len(data), 'length')
    return len(doc['sections']), off


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('out', type=Path, nargs='?', help='output directory of the literals build.sh')
    ap.add_argument('--register', action='store_true')
    ap.add_argument('--verify', action='store_true')
    args = ap.parse_args()
    if args.verify:
        print('verified', *verify())
    else:
        register(compare(args.out), args.register)
