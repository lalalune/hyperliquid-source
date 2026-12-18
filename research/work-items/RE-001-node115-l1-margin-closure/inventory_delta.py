"""RE-001 #3929. Reconcile disjoint L1 proposals against the independent owner study."""
import csv
import gzip
import io
import json
import subprocess
from collections import Counter
import capstone

from rebuild import HERE, own, sha, check, save, CONVERT, COLLECT, BUILD, DEDUP
import inventory as inv

REV = '1f0f5564caf627047973d7736eff1c40ec380767'
READERS = {0x1dbbaf0, 0x1de1620, 0x274f2a0, 0x2796500, 0x37426b0,
           0x38b6670, 0x3f4a540, 0x3f78ce0, 0x4d72020, 0x596f890}
SLOT = 0x64e4ce8


def tsv(stream):
    return csv.DictReader(stream, delimiter='\t')


def packed(rows):
    return ('\n'.join('\t'.join(r) for r in rows)+'\n').encode()


def run(im, ranges, rows):
    ends = dict(ranges)
    inv.BASE = REV
    reg, digest, skipped = inv.catalogue(im, ends)
    edges, incoming, loc, names, slots, outside = inv.graph(im, ends, rows)
    pointer = subprocess.check_output(['git','show', REV+':research/work-items/'
                                          'RE-001-node115-function-owners/owners.tsv.gz'])
    owner_file = (HERE.parent/'RE-001-node115-function-owners/owners.tsv.gz').read_bytes()
    # Main updated owners.tsv.gz after the reference commit. Use only the pinned object.
    oid = pointer.split(b'oid sha256:')[1].splitlines()[0].decode()
    if sha(owner_file) != oid:
        base = subprocess.check_output(['git','rev-parse','--git-common-dir'],text=True).strip()
        owner_file = (HERE.parents[2]/base/'lfs/objects'/oid[:2]/oid[2:4]/oid).read_bytes()
    check(('oid sha256:'+sha(owner_file)).encode() in pointer.splitlines(), 'owner LFS digest')
    report = {}
    for r in tsv(io.StringIO(gzip.decompress(owner_file).decode())):
        a = int(r['start_va'],16)
        check(a not in report and ends[a] == int(r['end_va'],16), hex(a))
        report[a] = (r['owner'].removeprefix('component:') or '?', r['class'], r['rule'])
    check(len(report) == len(ends), 'owner coverage')
    prior, basis, packets = {}, {}, {}
    with (inv.HERE/'order/members.tsv').open() as stream:
        for r in tsv(stream):
            a = int(r['start'],16)
            check(a not in prior and ends[a] == int(r['end'],16), hex(a))
            prior[a], basis[a] = r['owner'], r['basis']
            if r['packet'] != '-':
                packets[a] = r['packet']
    check(len(prior) == 7320, 'parent')
    owners = dict(prior)
    for a, (c, status, dep) in reg.items():
        owners[a] = c
        if prior.get(a) != c:
            basis[a] = 'dependency' if dep else 'catalogue'
    doc = json.loads((HERE/'comparison.json').read_bytes())
    check(doc['sha256'] == own.SHA, 'comparison')
    for r in doc['records'][:8]:
        a = r['start']
        check(ends[a] == r['end'] and r['relocation_qualified'] and
              im.data[im.offset(a):im.offset(a)+ends[a]-a].hex() == r['target_hex'], hex(a))
        packets[a] = 'raw' if r['raw_equal'] else 'reloc'
    init = doc['builtin']
    a = init['start']
    check(a == 0x38dfb50 and ends[a] == init['end'] and prior[a] == 'risk' and a not in reg and
          im.data[im.offset(a):im.offset(a)+ends[a]-a].hex() == init['target_hex'] and
          len(bytes.fromhex(init['source_hex'])) != ends[a]-a and
          (init['collector']['start'], 'B') in edges[a], 'initializer')
    packets[a] = 'extent'
    check({CONVERT, BUILD, DEDUP, COLLECT}.isdisjoint(reg) and prior[CONVERT] == 'risk', 'base')
    check(incoming[CONVERT] == {(r,'B') for r in READERS} and
          incoming[BUILD] == {(CONVERT,'B'),(0x38dfb50,'B')} and
          incoming[COLLECT] == {(CONVERT,'B')} and (DEDUP,'B') in edges[BUILD], 'call graph')
    check([p for p,t in im.relative.items() if t == CONVERT] == [SLOT], 'converter GOT')
    owners[BUILD], basis[BUILD] = 'risk', 'tier map'
    owners[CONVERT], basis[CONVERT] = 'risk', 'snapshot'
    for a in (COLLECT, DEDUP):
        owners[a] = 'rust-alloc'
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    readers = []
    for a in sorted(READERS):
        data = im.data[im.offset(a):im.offset(a)+ends[a]-a]
        calls = [i for i in md.disasm(data,a) if i.mnemonic == 'call'
                 and i.bytes[:2] == b'\xff\x15' and i.address+i.size+i.disp == SLOT]
        check(len(calls) == 1, hex(a))
        site = calls[0]
        readers.append(dict(start=hex(a), end=hex(ends[a]), call=hex(site.address), raw=site.bytes.hex(),
                            owner=owners.get(a,'?'), independent=report[a],
                            other_branches=sorted(hex(b) for b,k in edges[a] if k=='B' and b!=CONVERT)))
    out = [['owner','start','end','prior','basis','comparison','packet','shape','xref',
            'data_slots','locations','decoder','independent_owner','confidence','rule']]
    # Cross-component conflicts remain visible. Do not use a model label as a new seed.
    stops = set(owners) | {0x451b950, 0x3d526f0, 0x46dd7b0}
    members, shapes, extra, stats = set(), {}, set(), {}
    for c in inv.LANE:
        starts = {a for a,owner in owners.items() if owner == c}
        check(not members & starts, 'overlap')
        members.update(starts)
        branches, pointers, tails = (set(inv.walk(starts, edges, stops, mode))-stops
                                     for mode in ('B','BAPV','BAPVT'))
        check(branches <= pointers <= tails, c)
        extra.update(tails)
        counts, groups, conflicts = Counter(), set(), Counter()
        for a in sorted(starts):
            body = im.data[im.offset(a):im.offset(a)+ends[a]-a]
            norm, whole = inv.classes.normalize(md, body, a)
            check(whole, hex(a))
            shape = shapes.setdefault(sha(norm), a)
            groups.add(shape)
            status = reg[a][1] if a in reg else packets.get(a, 'open')
            counts[status] += 1
            other, confidence, rule = report[a]
            if other != c:
                conflicts[other] += 1
            witness = sorted((owners.get(n) != c, k.startswith('T'), f'{d}{n:x}:{k}')
                             for d,g in [('from',incoming),('to',edges)]
                             for n,k in g.get(a, ()) if n != a)
            out.append([c,hex(a),hex(ends[a]),prior.get(a,'-'),basis[a],status,packets.get(a,'-'),
                        hex(shape),witness[0][2] if witness else '-',inv.join(map(hex,slots.get(a,()))),
                        inv.join(f'{k}:{p:x}' for k,p in loc.get(a,())),
                        inv.join(f'{p:x}:{t}' for p,t in names.get(a,())),other,confidence,rule])
        stats[c] = dict(proposed=len(starts), counts=counts, shapes=len(groups),
                        branches=len(branches), extra_pointers=len(pointers-branches),
                        extra_tails=len(tails-pointers), conflicts=conflicts,
                        held=sum(1 for a in ends if report[a][0]==c and a not in starts))
    held = [['start','end','independent_owner','confidence','rule','allocation','frontier']]
    for a in sorted(ends):
        if report[a][0] in inv.LANE and report[a][0] != owners.get(a):
            held.append([hex(a),hex(ends[a]),*report[a],owners.get(a,'-'),'yes' if a in extra else 'no'])
    summary = dict(sha256=own.SHA, snapshot=REV, catalogue_sha256=digest, independent_sha256=sha(owner_file),
                   fdes=len(ends), excluded_partial=len(skipped), proposed=len(members), shapes=len(shapes),
                   prior_disagreements=sum(report[a][0] not in (c,'?') for a,c in prior.items()),
                   prior_unknowns=sum(report[a][0]=='?' for a in prior), frontier=len(extra),
                   components=stats, converter_slot=hex(SLOT), readers=readers,
                   builder_callers=sorted(hex(a) for a,k in incoming[BUILD]),
                   removed={hex(a):owners[a] for a in sorted(set(prior)-members)})
    save('members.tsv', packed(out))
    save('held.tsv', packed(held))
    save('summary.json', (json.dumps(summary,indent=2,sort_keys=True)+'\n').encode())


if __name__ == '__main__':
    print(own.SHA, REV)
    run(*own.graph(2))
