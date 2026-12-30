#!/usr/bin/env python3
"""Re-derive the call structure of the seven #115 ValidatorL1VoteAction serializers (issue #3912).

Without arguments: recompute everything from artifacts/node/115/hl-node and the registry and compare it with
records.json; three mutation controls must be rejected. --write stores records.json.
"""
import bisect
import copy
import hashlib
import json
import struct
import sys
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import load_registry  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

NODE = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
COPIES = [0x50cd9b0, 0x50cee10, 0x50d0cc0, 0x50d20a0, 0x46d0470, 0x46cde00, 0x46d1dd0]
ODO = 'Serialize for OutcomeDeployOperation'


def _strict_object_pairs_215_2204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


class Image:
    def __init__(self):
        self.data = NODE.read_bytes()
        assert hashlib.sha256(self.data).hexdigest() == SHA, 'wrong target'
        self.ends = {r['start']: r['end'] for r in eh_frame_records(self.data)[1]}
        self.starts = sorted(self.ends)
        self.text = next(s for s in sections(self.data) if s['name'] == '.text')
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self._calls = None

    def body(self, start):
        t = self.text
        return self.data[t['offset'] + start - t['address']:t['offset'] + self.ends[start] - t['address']]

    def owner(self, address):
        i = bisect.bisect_right(self.starts, address) - 1
        return self.starts[i] if i >= 0 and address < self.ends[self.starts[i]] else None

    def insns(self, start):
        return list(self.md.disasm(self.body(start), start))

    def calls(self, start):
        """Direct call/jmp rel32 destinations outside the function, in order: (site, destination, kind)."""
        out = []
        for i in self.insns(start):
            if i.mnemonic in ('call', 'jmp') and i.op_str.startswith('0x'):
                d = int(i.op_str, 16)
                if not start <= d < self.ends[start]:
                    out.append((i.address, d, i.mnemonic))
        return out

    def callers(self, destination):
        """Functions with an E8/E9 rel32 to destination anywhere in .text (byte scan, then FDE owner)."""
        t, found = self.text, set()
        raw = self.data[t['offset']:t['offset'] + t['size']]
        target = destination - t['address']
        for op in (b'\xe8', b'\xe9'):
            i = raw.find(op)
            while i != -1 and i + 5 <= len(raw):
                if i + 5 + struct.unpack_from('<i', raw, i + 1)[0] == target:
                    f = self.owner(t['address'] + i)
                    if f is not None:
                        found.add(f)
                i = raw.find(op, i + 1)
        return sorted(found)


def derive(image, registry, copies):
    labels = {w['start']: w['label'] for w in registry}
    odo = sorted(a for a, label in labels.items() if label == ODO)
    rows = []
    for start in copies:
        if start not in image.ends:
            rows.append(dict(start=hex(start), problem='no FDE starts here'))
            continue
        body = image.body(start)
        sites = image.calls(start)
        counts = {}
        for _, d, _ in sites:
            counts[d] = counts.get(d, 0) + 1
        # The tuple-variant writer: called four times, every call passing the variant-name length 1, either on the
        # stack (`push 2; push 1`: the full signature) or in ecx (`mov ecx, 1`: name and index arguments removed).
        insns = image.insns(start)
        index = {i.address: k for k, i in enumerate(insns)}
        tuple_writers = []
        for d, n in counts.items():
            if n != 4:
                continue
            forms = set()
            for site, x, kind in sites:
                if x == d:
                    before = [insns[index[site] - j].mnemonic + ' ' + insns[index[site] - j].op_str for j in (3, 2, 1)]
                    forms.add('stack' if before[1:] == ['push 2', 'push 1'] else 'register' if 'mov ecx, 1' in before else None)
            if len(forms) == 1 and None not in forms:
                tuple_writers.append(dict(writer=hex(d), size=image.ends[d] - d, form=forms.pop(),
                                          callers=[hex(c) for c in image.callers(d)]))
        paired = [int(c, 16) for t in tuple_writers for c in t['callers'] if c != hex(start)]
        # Writers called once here and also from the paired VoteGlobalAction copy.
        shared = []
        if len(paired) == 1:
            theirs = {}
            for _, d, _ in image.calls(paired[0]):
                theirs[d] = theirs.get(d, 0) + 1
            shared = [dict(writer=hex(d), size=image.ends.get(d, d) - d, calls_from_pair=theirs[d])
                      for d in sorted(counts) if counts[d] == 1 and d in theirs]
        # Writers reaching OutcomeDeployOperation::serialize through one entry writer (registered label).
        o_arm = []
        for d in counts:
            if d in image.ends:
                for _, e, _ in image.calls(d):
                    hit = [x for _, x, _ in image.calls(e) if x in odo] if e in image.ends else []
                    if hit:
                        o_arm.append(dict(writer=hex(d), entry=hex(e), serializer=hex(hit[0])))
                        break
        variant = [hex(d) for d in sorted(counts) if 'serialize_newtype_variant' in labels.get(d, '')]
        rows.append(dict(start=hex(start), size=len(body), sha256=hashlib.sha256(body).hexdigest(),
                         distinct_callees=len(counts), call_sites=len(sites),
                         o_arm=o_arm, tuple_writers=tuple_writers, paired_with=[hex(c) for c in paired],
                         shared_single_calls=shared, labelled_newtype_variant_writers=variant))
    return dict(target_sha256=SHA, outcome_deploy_serializers=[hex(a) for a in odo], copies=rows)


def check(found, stored):
    problems = []
    if found != stored:
        for a, b in zip(found['copies'], stored['copies']):
            if a != b:
                problems.append(f'{b["start"]}: differs')
        if found['outcome_deploy_serializers'] != stored['outcome_deploy_serializers']:
            problems.append('OutcomeDeployOperation serializers differ')
        problems = problems or ['records differ']
    for row in stored['copies']:
        if len(row.get('tuple_writers', [])) != 1 or len(row.get('paired_with', [])) != 1:
            problems.append(f'{row["start"]}: claim does not hold')
    return problems


def main():
    image = Image()
    registry = [w for w in load_registry(ROOT)['windows'] if w['target'] == 'node115']
    found = derive(image, registry, COPIES)
    if '--write' in sys.argv:
        (HERE / 'records.json').write_text(json.dumps(found, indent=1) + '\n')
    stored = json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_215_2204)
    problems = check(found, stored)
    for p in problems:
        print('FAIL', p)
    assert not problems, f'{len(problems)} problems'
    controls = {}
    shifted = derive(image, registry, [COPIES[0] + 16] + COPIES[1:])
    controls['start shifted by 16'] = check(shifted, stored)
    vote = derive(image, registry, [0x53b7790] + COPIES[1:])
    controls['VoteGlobalAction copy 0x53b7790 in place of 0x50cd9b0'] = check(vote, stored)
    claim = copy.deepcopy(stored)
    claim['copies'][0]['tuple_writers'][0]['form'] = 'register'
    controls['register form claimed for 0x50cd9b0'] = check(found, claim)
    for name, p in controls.items():
        assert p, f'control not rejected: {name}'
        print(f'control rejected: {name} ({p[0]})')
    for row in found['copies']:
        print(row['start'], row['size'], 'O-arm', [o['writer'] for o in row['o_arm']],
              'tuple', [(t['writer'], t['size'], t['form']) for t in row['tuple_writers']], 'pair', row['paired_with'],
              'shared', [(x['writer'], x['size']) for x in row['shared_single_calls']])
    print('OK')


if __name__ == '__main__':
    main()
