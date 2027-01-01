"""Place four #115 MessagePack serializers using calls and keys outside all four."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from multisig_objects import SOURCES, source
from signature_replay import SHA, TARGET, model, need, sha
from byte_progress import compare

ALT = HERE.with_name('RE-010-alt-action-serializers')
DISPATCH = HERE.with_name('RE-005-node115-action-serialize-dispatch')
START = {'signature': 0x2dd2be0, 'tagged': 0x3c26bf0, 'bare': 0x3c27530,
         'payload': 0x3d2fb50}
INTERVALS = [(s, s+SOURCES[name][2]) for name, s in START.items()]
# Also leave both other MessagePack Signature implementations out of the search.
INTERVALS += [(s, s+389) for s in (0x46e1500, 0x53d7120)]
RMP = ('write_array_len', 'write_map_len', 'write_str', 'write_uint')


def disjoint(start, end):
    return all(end <= lo or start >= hi for lo, hi in INTERVALS)


def read(image, start, size):
    need(disjoint(start, start+size), 'held text read')
    i = image.offset(start)
    return image.blob[i:i+size]


def destination(code, start, off):
    return start+off+4+struct.unpack_from('<i', code, off)[0]


def checked(image, row, archive):
    start, end = row['start'], row['end']
    need(image.exact_fde(start) == (start, end), 'external FDE')
    raw = read(image, start, end-start)
    offset = row['source_offset']
    rust = archive[offset:offset+len(raw)]
    need(row['source_body_sha256'] == sha(rust) and
         compare(rust, raw, row['relocations'])['relocation_qualified'], 'unverified external body')
    return raw


def consensus(values, role, minimum=1):
    need(len(values) >= minimum and len(set(values)) == 1, 'disagreement for '+role)
    return values[0]


def dispatch(image):
    data = json.loads((DISPATCH/'records.json').read_bytes())
    need(data['target_sha256'] == SHA, 'Action identity')
    row, = [r for r in data['records'] if '..Action$GT$9serialize' in r['compiled_symbol']]
    body = checked(image, row, (DISPATCH/'rebuilt.bin').read_bytes())
    children = set()
    for rel in row['relocations']:
        if rel['kind'] == 4:
            off = rel['offset']
            need(body[off-1] in (0xe8, 0xe9), 'dispatch edge')
            children.add(destination(body, row['start'], off))
    need(START['tagged'] in children, 'missing MultiSig arm')
    return row['start'], children


def roles(ref):
    if not ref or not ref[1]:
        return None
    kind, name = ref
    if kind == 'bytes':
        return ('literal', name)
    if kind != 'symbol':
        return None
    for op in RMP:
        if name.startswith('_ZN3rmp6encode') and name.endswith(op):
            return op
    if 'U256$u20$as' in name and '9serialize' in name:
        return 'U256'
    if 'Signature$GT$9serialize' in name:
        return 'signature'
    return None


def external(image):
    data = json.loads((ALT/'comparison.json').read_bytes())
    need(data['target_sha256'] == SHA, 'peer identity')
    archive = (ALT/'bodies.bin').read_bytes()
    rows = {w['start']: w for w in data['records'] if disjoint(w['start'], w['end'])}
    fields = {}
    for start, row in rows.items():
        refs = defaultdict(list)
        for ref, rel in zip(row['refers'], row['relocations'], strict=True):
            name = roles(ref)
            if name is not None:
                refs[name].append(rel)
        fields[start] = refs

    checked_bodies = {}

    def resolve(start, role):
        if start not in checked_bodies:
            checked_bodies[start] = checked(image, rows[start], archive)
        body = checked_bodies[start]
        values = []
        for rel in fields[start][role]:
            off = rel['offset']
            literal = isinstance(role, tuple)
            need((rel['kind'], rel['width'], rel['addend']) == (2 if literal else 4, 4, -4),
                 'peer relocation')
            result = destination(body, start, off)
            if literal:
                key = bytes.fromhex(role[1])
                ro = image.named['.rodata']
                need(ro['address'] <= result <= ro['address']+ro['size']-len(key) and
                     read(image, result, len(key)) == key, 'peer key')
            else:
                need(body[off-1] in (0xe8, 0xe9), 'peer branch')
                image.exact_fde(result)
            values.append((off, result))
        return values

    return rows, fields, resolve


def key_addresses(rows, fields, resolve):
    evidence = {}
    for name, suffix, keys, count in (
        ('signature', '..Signature$GT$9serialize', ('r', 's', 'v'), 2),
        ('tagged', '..MultiSigAction$GT$9serialize', ('signatureChainId', 'signatures', 'payload'), 1),
        ('payload', '..MultiSigPayload$GT$9serialize', ('multiSigUser', 'outerSigner', 'action'), 1),
        ('bare', '', ('UnvalidatedCollection',), 2),
    ):
        literals = [('literal', k.encode().hex()) for k in keys]
        eligible = [s for s, row in rows.items() if row['symbol'].endswith(suffix)
                    and all(k in fields[s] for k in literals)]
        selected = sorted(eligible, key=lambda s: (abs(s-START[name]), s))[:count]
        need(len(selected) == count, 'key peers')
        for key, role in zip(keys, literals):
            sites = [(s, off, value) for s in selected for off, value in resolve(s, role)]
            evidence[key] = dict(sites=sites, destination=consensus([v for _, _, v in sites], key))
    return evidence


def groups(image):
    action, children = dispatch(image)
    rows, fields, resolve = external(image)
    arrays = {s: resolve(s, 'write_array_len') for s in rows if 'write_array_len' in fields[s]}
    from_dispatch = [(s, o, addr) for s in sorted(children & arrays.keys()) for o, addr in arrays[s]]
    multi = consensus([a for _, _, a in from_dispatch], 'Action array', 2)

    parents = {}
    for s, row in rows.items():
        if (s in arrays and row['symbol'].endswith('serialize_newtype_struct')
                and 'signature' in fields[s]):
            calls = resolve(s, 'signature')
            parents[s] = dict(array=consensus([a for _, a in arrays[s]], 'parent array'), calls=calls)
    parent, = [s for s, p in parents.items()
               if sum(a == START['signature'] for _, a in p['calls']) >= 2]
    wrapper, = [s for s, p in parents.items() if p['array'] == multi]
    signature = parents[parent]['array']
    need(signature != multi, 'collapsed writer families')

    families, mixed = {}, {}
    for family, array in [('signature', signature), ('multisig', multi)]:
        # Some collection loops use two output writers. Restrict the vote to
        # struct encoders that also emit both a U256 and an unsigned scalar.
        evidence = {}
        group = [s for s, sites in arrays.items() if {a for _, a in sites} == {array}]
        eligible = [s for s in group if all(k in fields[s] for k in (*RMP, 'U256'))]
        for role in (*RMP, 'U256'):
            sites = [(s, off, value) for s in sorted(eligible) if role in fields[s]
                     for off, value in resolve(s, role)]
            need(len({s for s, _, _ in sites}) >= 2, 'independent witnesses')
            evidence[role] = dict(sites=sites, destination=consensus([a for _, _, a in sites], role))
        families[family] = evidence
        mixed[family] = {}
        for s in group:
            if 'write_str' in fields[s]:
                calls = resolve(s, 'write_str')
                if len({addr for off, addr in calls}) > 1:
                    mixed[family][s] = calls

    # Each U256 writer has one indirect hex call and two direct string writes.
    slots = []
    for group in families.values():
        start = group['U256']['destination']
        need(image.exact_fde(start)[1]-start == 915, 'U256 extent')
        code = read(image, start, 915)
        need(code[832:834] == b'\xff\x15', 'U256 indirect call')
        slots.append(destination(code, start, 834))
        for off in (845, 903):
            need(code[off-1] == 0xe8 and
                 destination(code, start, off) == group['write_str']['destination'], 'U256 string call')
    slot = consensus(slots, 'to_hex_raw', 2)
    hex_fn = image.relative()[slot]
    image.exact_fde(hex_fn)
    need(sum(v == hex_fn for v in image.relative().values()) == 1, 'ambiguous hex GOT')
    return dict(action=action, dispatch_arrays=from_dispatch, parents=parents, mixed_string_calls=mixed,
                signature_parent=parent, wrapper=wrapper, writers=families,
                keys=key_addresses(rows, fields, resolve), hex_slot=slot, hex_fn=hex_fn)


def place(name, spec, anchors):
    start, raw = START[name], source(name)
    need(sha(raw) == spec['body_sha256'], 'Rust body')
    family = anchors['writers']['signature' if name == 'signature' else 'multisig']
    bindings = {k: v['destination'] for k, v in family.items()}
    bindings.update({k: v['destination'] for k, v in anchors['keys'].items()})
    bindings.update(serialize_newtype_struct=anchors['wrapper'], serialize_field=START['payload'],
                    Action=anchors['action'], to_hex_raw=anchors['hex_slot'])
    out = bytearray(raw)
    sites = []
    for r in spec['fields']:
        off, role = r['offset'], r['role']
        kind = 2 if role in anchors['keys'] else (9 if role == 'to_hex_raw' else 4)
        need((r['kind'], r['width'], r['addend']) == (kind, 4, -4) and
             out[off:off+4] == bytes(4), 'compiler field')
        dest = bindings[role]
        struct.pack_into('<i', out, off, dest-(start+off+4))
        sites.append(dict(offset=off, role=role, destination=dest))
    return bytes(out), sites


def predict(image, fill):
    # The search can access only the redacted image and outside peer records.
    data = bytearray(image.blob)
    for a, b in INTERVALS:
        need(image.exact_fde(a) == (a, b), 'held FDE')
        pos = image.offset(a)
        data[pos:pos+b-a] = bytes([fill])*(b-a)
    anchors = groups(model.Image(bytes(data)))
    specs = json.loads((HERE/'objects.json').read_bytes())
    return anchors, {name: place(name, specs[name], anchors) for name in START}


def analyze(image):
    anchors, placed = predict(image, 0)
    need((anchors, placed) == predict(image, 255), 'held text sensitivity')
    rows, archive = {}, bytearray()
    for name, (body, fields) in placed.items():
        start = START[name]
        pos = image.offset(start)
        target = image.blob[pos:pos+len(body)]
        need(body == target, 'placement mismatch for '+name)
        shifts = []
        for field in fields:
            off = field['offset']
            bad = bytearray(body)
            struct.pack_into('<i', bad, off, field['destination']+8-(start+off+4))
            need(bad != target, 'shift accepted')
            shifts.append(off)
        rows[name] = dict(start=start, end=start+len(body), offset=len(archive),
                          before=compare(source(name), target, []), after=compare(body, target, []),
                          fields=fields, rejected_shifts=shifts, body_sha256=sha(body))
        archive += body
    return dict(target_sha256=SHA, held=INTERVALS, anchors=anchors, records=rows), bytes(archive)


def render(result):
    return json.dumps(result, indent=2, sort_keys=True)+'\n'


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    report, blob = analyze(model.load_image(TARGET, SHA))
    files = {'comparison.json': render(report), 'placed.hex': blob.hex()+'\n'}
    if parser.parse_args().write:
        for path, text in files.items():
            (HERE/path).write_text(text)
    for path, text in files.items():
        need((HERE/path).read_text() == text, 'drift in '+path)
    print('node115', SHA)
    for name, row in report['records'].items():
        print(name, hex(row['start']), row['before']['raw_equal_bytes'], '->',
              row['after']['raw_equal_bytes'], 'raw bytes, rejected shifts', len(row['rejected_shifts']))
