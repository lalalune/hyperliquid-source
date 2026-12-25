"""Compare the two pending foundation rows only after predictions are fixed."""
from pathlib import Path
import json
import sys

from capture_tx import HERE, ARMS, c, NODE, require, sha
from verify_tx import legacy


def export(folder,t):
    proof = c.read(folder,'prediction')
    raw = (folder/'placed.bin').read_bytes()
    prior = c.read(HERE,'prior')['prior']
    rows = []
    replacements = []
    base = 'research/work-items/'+HERE.name
    for start,old,record in zip(ARMS[:2],prior,proof['records'][1:3],strict=True):
        previous = old['row']
        at,n = record['source_offset'],record['size']
        placed = raw[at:at+n]
        ref = t.read(start,n)
        require(start == previous['start'] == int(record['start'],16) and n==241,'assignment')
        require(placed == ref and sha(placed) == previous['target_body_sha256'] == record['placed_sha256'],
                'unmasked comparison')
        code = bytes.fromhex(c.read(folder,'compiler')[record['label']]['body'])
        obj = c.scan.mask(placed,[f[0] for f in record['fields']])
        require(obj == code and sha(code)==record['object_sha256'], 'unplaced object')
        count = lambda value: sum(a==b for a,b in zip(value,ref,strict=True))
        rows.append(dict(id=previous['id'], start=start, end=start+n, target_sha256=sha(ref),
                         object_sha256=sha(code), placed_sha256=sha(placed), source_offset=at,
                         prior_sha256=sha(bytes.fromhex(old['body'])), raw_object=count(code),
                         prior=count(bytes.fromhex(old['body'])), placed=count(placed), fields=record['fields'],
                         prior_open=old['relocations'], relocations=[]))
        candidate = {k:v for k,v in previous.items() if k not in
                     ('source','source_kind','boundary_basis','evidence','relocations','prior_candidate')}
        candidate.update(
            source=dict(path=base+'/placed.bin',encoding='binary',offset=at,length=n,body_sha256=sha(placed)),
            source_kind='Rust 1.95.0 Alloy signed drop from one archive reader link with independent placements',
            boundary_basis=('Full #115 and compiler FDE, CIE, CFA, LSDA, and 241-byte symbol. '
                            'External tag decoders and compiler peers predict all ten relocations '
                            'with nine entire text windows hidden.'),
            evidence=base+'/comparison.json', prior_candidate=previous)
        replacements.append(candidate)
    return dict(target_sha256=NODE, placed_sha256=sha(raw), records=rows), dict(windows=replacements)


def main():
    t=c.refs.Target()
    require(sha(t.elf.data)==NODE, 'node digest')
    folder = Path(sys.argv[1]) if len(sys.argv)>1 else HERE
    comparison, replacements = export(folder,t)
    raw = (folder/'placed.bin').read_bytes()
    placed = {row['start']:raw[row['source_offset']:row['source_offset']+241] for row in comparison['records']}
    legacy(t,placed,False)
    if len(sys.argv)==3:
        out=Path(sys.argv[2])
        out.mkdir(exist_ok=True)
        for key,data in [('comparison',comparison),('replacements',replacements)]:
            (out/(key+'.json')).write_text(json.dumps(data,indent=2)+'\n')
    else:
        require(c.read(folder,'comparison')==comparison,'comparison export')
    print('Two foundation dependencies, old 410/482, placed 482/482, no remaining text masks')


if __name__=='__main__':
    main()
