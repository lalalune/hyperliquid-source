"""Re-derive the owner of eleven node #115 serializer windows from callers and field keys.

Every fact is read from the captured ELF. Nothing is executed and no external tool is used.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
# The ten FeeTracker keys and the Clearinghouse keys that the parent serializers load.
FEE_TRACKER = ('fee_schedule', 'user_states', 'referrer_states', 'code_to_referrer',
               'referral_bucket_millis', 'total_fees_collected', 'total_spot_fees_collected',
               'collected_builder_fees', 'trials_disabled', 'unrewarded_users')
CLEARINGHOUSE = ('user_to_state', 'users_with_positions', 'asset_to_oi_szi', 'open_order_tracker',
                 'total_net_deposit', 'perform_auto_deleveraging', 'adl_shortfall_remaining',
                 'bridge2_withdraw_fee', 'daily_exchange_scaled_and_raw_vlms',
                 'override_max_signed_distances_from_oracle', 'last_set_global_time')
# (start, parent serializers, own key, owner component, previous component)
WINDOWS = (
    (0x28b7cf0, (), None, 'fees', 'abci'),
    (0x293d7c0, (0x28b7cf0,), 'total_fees_collected', 'fees', 'abci'),
    (0x293f620, (0x28b7cf0,), 'collected_builder_fees', 'fees', 'abci'),
    (0x3d33bc0, (0x3c13960,), 'total_fees_collected', 'fees', 'abci'),
    (0x3d34830, (0x3c13960,), 'total_spot_fees_collected', 'fees', 'abci'),
    (0x282e080, (0x27502f0,), 'daily_exchange_scaled_and_raw_vlms', 'risk', 'fees'),
    (0x282ec90, (0x274fba0,), 'daily_exchange_scaled_and_raw_vlms', 'risk', 'fees'),
    (0x44f5e80, (0x4481b40,), 'daily_exchange_scaled_and_raw_vlms', 'risk', 'fees'),
    (0x44f8850, (0x4481380,), 'daily_exchange_scaled_and_raw_vlms', 'risk', 'fees'),
    (0x5b68f20, (0x5aec1f0,), 'daily_exchange_scaled_and_raw_vlms', 'risk', 'fees'),
    (0x5b6ad90, (0x5aec940,), 'daily_exchange_scaled_and_raw_vlms', 'risk', 'fees'),
)
# Decoder functions that load both the struct name and the keys.
DECODERS = {
    'fees': (0x1c0f1a0, b'struct FeeTracker with 10 elements', FEE_TRACKER),
    'risk': (0x1beb080, b'struct Clearinghouse with 19 elements', CLEARINGHOUSE),
}
LEA = re.compile(rb'[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]', re.S)


class Image:
    def __init__(self, data):
        self.data = data
        self.secs = {s['name']: s for s in sections(data)}
        self.ends = {f['start']: f['end'] for f in fde_extents(data)[1]}
        rela = self.secs['.rela.dyn']
        self.relative = {}
        for off in range(rela['offset'], rela['offset'] + rela['size'], 24):
            where, info, addend = struct.unpack_from('<QQq', data, off)
            if info & 0xffffffff == 8:
                self.relative[where] = addend

    def offset(self, va):
        for s in self.secs.values():
            if s['address'] and s['address'] <= va < s['address'] + s['size']:
                return s['offset'] + va - s['address']
        raise ValueError(f'unmapped address {va:#x}')

    def body(self, start):
        off = self.offset(start)
        return self.data[off:off + self.ends[start] - start]

    def lea_targets(self, start):
        body = self.body(start)
        for m in LEA.finditer(body):
            if m.end() + 4 <= len(body):
                yield start + m.end() + 4 + struct.unpack_from('<i', body, m.end())[0]

    def keys(self, start, names):
        ro = self.secs['.rodata']
        found = set()
        for va in self.lea_targets(start):
            if ro['address'] <= va < ro['address'] + ro['size']:
                at = self.data[self.offset(va):self.offset(va) + 48]
                found.update(n for n in names if at.startswith(n.encode()))
        return sorted(found)

    def direct_callers(self, targets):
        text = self.secs['.text']
        blob = self.data[text['offset']:text['offset'] + text['size']]
        out = {t: set() for t in targets}
        order = sorted(self.ends)
        import bisect
        pos = min(blob.find(b'\xe8'), len(blob))
        while 0 <= pos < len(blob) - 4:
            va = text['address'] + pos
            dest = va + 5 + struct.unpack_from('<i', blob, pos + 1)[0]
            if dest in out:
                i = bisect.bisect_right(order, va) - 1
                inside = i >= 0 and va < self.ends[order[i]]
                out[dest].add(order[i] if inside else 0)
            pos = blob.find(b'\xe8', pos + 1)
        return out

    def struct_text(self, start, text):
        # The struct name sits in a relocated (pointer, length) pair that the decoder loads.
        for va in self.lea_targets(start):
            ptr = self.relative.get(va)
            if ptr is None:
                continue
            size = struct.unpack_from('<Q', self.data, self.offset(va) + 8)[0]
            if size == len(text) and self.data[self.offset(ptr):self.offset(ptr) + size] == text:
                return hex(va)
        return None


def analyse(data):
    img = Image(data)
    callers = img.direct_callers([w[0] for w in WINDOWS])
    pointers = {a for a in img.relative.values()}
    rows = []
    for start, parents, key, owner, before in WINDOWS:
        names = FEE_TRACKER if owner == 'fees' else CLEARINGHOUSE
        rows.append({
            'start': hex(start), 'bytes': img.ends[start] - start,
            'owner': owner, 'previous_component': before,
            'direct_callers': sorted(hex(c) for c in callers[start]),
            'address_taken_by_relocation': start in pointers,
            'own_keys': img.keys(start, names),
            'parent_keys': {hex(p): img.keys(p, names) for p in parents},
        })
    decoders = {}
    for owner, (start, text, names) in DECODERS.items():
        decoders[owner] = {'start': hex(start), 'struct_text': text.decode(),
                           'struct_text_slot': img.struct_text(start, text),
                           'keys': img.keys(start, names)}
    return {'target_sha256': SHA, 'windows': rows, 'decoders': decoders}


def validate(result):
    """Raise if the recorded facts do not support the claimed owners."""
    spec = {hex(w[0]): w for w in WINDOWS}
    for owner, names in (('fees', FEE_TRACKER), ('risk', CLEARINGHOUSE)):
        dec = result['decoders'][owner]
        if dec['struct_text_slot'] is None or len(dec['keys']) < 5:
            raise ValueError(f'{owner}: decoder does not bind the struct name to its keys')
    for row in result['windows']:
        start, parents, key, owner, _ = spec[row['start']]
        names = result['decoders'][owner]['keys']
        if key is None:
            if len(set(row['own_keys']) & set(names)) < 4:
                raise ValueError(row['start'] + ': too few struct keys')
            continue
        if row['own_keys'] != [key]:
            raise ValueError(row['start'] + ': key differs')
        if row['direct_callers'] != [hex(p) for p in parents] or row['address_taken_by_relocation']:
            raise ValueError(row['start'] + ': not exclusive to the parent serializer')
        for keys in row['parent_keys'].values():
            if len(set(keys) & set(names)) < 4:
                raise ValueError(row['start'] + ': parent is not the claimed struct')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--write', action='store_true')
    args = p.parse_args()
    data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA:
        raise SystemExit('target digest mismatch')
    result = analyse(data)
    for row in result['windows']:
        print(row['start'], row['bytes'], row['previous_component'], '->', row['owner'],
              'callers', ','.join(row['direct_callers']), 'keys', ','.join(row['own_keys']),
              'parent_keys', {k: len(v) for k, v in row['parent_keys'].items()})
    for owner, dec in result['decoders'].items():
        print('decoder', dec['start'], dec['struct_text'], 'slot', dec['struct_text_slot'],
              'keys', len(dec['keys']), ','.join(dec['keys']))
    validate(result)
    path = HERE / 'records.json'
    text = json.dumps(result, indent=1) + '\n'
    if args.write:
        path.write_text(text, encoding="utf-8")
    elif path.read_text(encoding="utf-8") != text:
        raise SystemExit('records.json differs')
    print('owners supported:', len(result['windows']))


if __name__ == '__main__':
    main()
