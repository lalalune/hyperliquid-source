"""Give untagged foundation copies the dependency tag of the tagged window they copy.

A window qualifies when its label names the window it copies (masked twin / duplicate / exact copy), that window carries a
dependency tag, and the two #115 bodies are the same function: same length, same instruction bytes outside RIP-relative
and branch displacement fields, the same absolute destination for every call, jump and RIP-relative operand that leaves
the function, and the same offset for every branch inside it. The binary is read as data and never run.
Without --apply it writes review.tsv and summary.json; with --apply it also sets the tag in research/byte-windows*.json.
"""
import csv, hashlib, io, json, re, sys
from pathlib import Path
import capstone
from capstone import x86
from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
ELF = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
REFS = [(re.compile(r'^masked twin of FDE (0x[0-9a-f]+) '), 'start'),
        (re.compile(r'^same-destination duplicate of ([\w.-]+):'), 'id'),
        (re.compile(r'^exact copy of ([\w.-]+) \('), 'id')]


EXPECTED_OFFLINE_LOG_EXACT = ['$ git rev-parse HEAD', 'f5847c3589a26d5d3d15bf2bb53eefa6e99fa14e', '$ python3 verify.py   (registry as on main)', '{"target_sha256": "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "copies_examined": 731, "verdicts": {"original untagged": {"windows": 173, "bytes": 20772}, "same function, tag added": {"windows": 89, "bytes": 15215}, "same function, tag present": {"windows": 233, "bytes": 28773}, "tag present, bodies differ": {"windows": 236, "bytes": 52982}}}', '$ python3 verify.py --apply', '{"target_sha256": "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "copies_examined": 731, "verdicts": {"original untagged": {"windows": 173, "bytes": 20772}, "same function, tag added": {"windows": 89, "bytes": 15215}, "same function, tag present": {"windows": 233, "bytes": 28773}, "tag present, bodies differ": {"windows": 236, "bytes": 52982}}}', "tagged 89 windows in ['research/byte-windows.json']", '$ python3 verify.py   (after tagging)', '{"target_sha256": "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "copies_examined": 731, "verdicts": {"original untagged": {"windows": 173, "bytes": 20772}, "same function, tag present": {"windows": 322, "bytes": 43988}, "tag present, bodies differ": {"windows": 236, "bytes": 52982}}}', '$ cut -f6,7 review.tsv | sort | uniq -c', '      1 original_dependency\tverdict', '    173 \toriginal untagged', '     51 rust-alloc\tsame function, tag present', '     10 rust-alloc\ttag present, bodies differ', '    229 rust-core\tsame function, tag present', '     96 rust-core\ttag present, bodies differ', '      8 rust-std\tsame function, tag present', '     15 rust-std\ttag present, bodies differ', '     34 vendored-crates\tsame function, tag present', '    115 vendored-crates\ttag present, bodies differ', '$ wc -l tagged.tsv', '90 tagged.tsv']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    apply = '--apply' in sys.argv
    out = Path(sys.argv[sys.argv.index('--out') + 1]) if '--out' in sys.argv else PACKET
    blob = ELF.read_bytes()
    assert hashlib.sha256(blob).hexdigest() == SHA
    elf = ELFFile(io.BytesIO(blob))
    text = elf.get_section_by_name('.text')
    t0, toff = text['sh_addr'], text['sh_offset']

    def body(w):
        return blob[toff + w['start'] - t0: toff + w['end'] - t0]

    reg = json.loads((ROOT / 'research/byte-windows.json').read_text())
    paths = ['research/byte-windows.json'] + reg.get('shards', [])
    docs = {p: (reg if p == 'research/byte-windows.json' else json.loads((ROOT / p).read_text())) for p in paths}
    by_id, by_start = {}, {}
    for p, d in docs.items():
        for w in d.get('windows', []):
            if w.get('target') == 'node115':
                by_id[w['id']] = (p, w)
                by_start.setdefault(w['start'], (p, w))
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True

    def shape(w):
        """Instruction list with displacement fields replaced by what they reach."""
        out, b = [], body(w)
        n = 0
        for ins in md.disasm(b, w['start']):
            n += ins.size
            raw = bytearray(ins.bytes)
            dest = None
            if ins.group(x86.X86_GRP_JUMP) or ins.group(x86.X86_GRP_CALL):
                op = ins.operands[0] if ins.operands else None
                if op is not None and op.type == x86.X86_OP_IMM:
                    dest = op.imm
                    k = ins.imm_offset
                    raw[k:k + ins.imm_size] = b'\0' * ins.imm_size
            for op in ins.operands:
                if op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP:
                    dest = ins.address + ins.size + op.mem.disp
                    k = ins.disp_offset
                    raw[k:k + ins.disp_size] = b'\0' * ins.disp_size
            if dest is not None and w['start'] <= dest < w['end']:
                dest = ('in', dest - w['start'])
            out.append((bytes(raw), dest))
        return out if n == len(b) else None

    rows, tag = [], []
    for p, d in docs.items():
        for w in d.get('windows', []):
            if w.get('target') != 'node115' or w['component'] != 'foundation':
                continue
            ref = None
            for rx, kind in REFS:
                m = rx.match(w['label'])
                if m:
                    ref = by_start.get(int(m[1], 16)) if kind == 'start' else by_id.get(m[1])
                    break
            if not m:
                continue
            row = {'start_va': hex(w['start']), 'window_id': w['id'], 'size': w['end'] - w['start'],
                   'dependency': w.get('dependency') or '', 'original': '', 'original_dependency': ''}
            if ref is None:
                rows.append({**row, 'verdict': 'original not registered'}); continue
            o = ref[1]
            row['original'] = o['id']
            row['original_dependency'] = o.get('dependency') or ''
            if not o.get('dependency'):
                verdict = 'original untagged'
            elif w.get('dependency') == o.get('dependency'):
                verdict = 'same function, tag present' if shape(w) is not None and shape(w) == shape(o) else 'tag present, bodies differ'
            elif w.get('dependency'):
                verdict = 'other tag'
            elif o['end'] - o['start'] != w['end'] - w['start']:
                verdict = 'kept: length differs'
            else:
                a, b = shape(w), shape(o)
                if a is None or b is None:
                    verdict = 'kept: does not decode'
                elif [x[0] for x in a] != [x[0] for x in b]:
                    verdict = 'kept: bytes differ'
                elif a != b:
                    verdict = 'kept: destinations differ'
                else:
                    verdict = 'same function, tag added'
                    tag.append((p, w, o['dependency']))
            rows.append({**row, 'verdict': verdict})
    cols = ['start_va', 'window_id', 'size', 'dependency', 'original', 'original_dependency', 'verdict']
    with (out / 'review.tsv').open('w', newline='') as fh:
        wr = csv.DictWriter(fh, cols, delimiter='\t', lineterminator='\n')
        wr.writeheader()
        for r in sorted(rows, key=lambda r: int(r['start_va'], 16)):
            wr.writerow(r)
    tally = {}
    for r in rows:
        e = tally.setdefault(r['verdict'], [0, 0]); e[0] += 1; e[1] += r['size']
    summary = {'target_sha256': SHA, 'copies_examined': len(rows),
               'verdicts': {k: {'windows': v[0], 'bytes': v[1]} for k, v in sorted(tally.items())}}
    (out / 'summary.json').write_text(json.dumps(summary, indent=1) + '\n')
    print(json.dumps(summary))
    if apply and tag:
        touched = set()
        lines = []
        for p, w, dep in tag:
            w['dependency'] = dep
            touched.add(p)
            lines.append('%s\t%s\t%s\n' % (w['id'], hex(w['start']), dep))
        for p in sorted(touched):
            if p == 'research/byte-windows.json':
                (ROOT / p).write_text(json.dumps(docs[p], indent=2) + '\n')
            else:
                (ROOT / p).write_text(json.dumps(docs[p], separators=(',', ':')) + '\n')
        (PACKET / 'tagged.tsv').write_text('window_id\tstart_va\tdependency\n' + ''.join(lines))
        print('tagged', len(tag), 'windows in', sorted(touched))


if __name__ == '__main__':
    main()
