"""Independent selected Bridge2 preimages; decoded named fields, not a checkpoint codec."""
import json
import math
import struct
import sys

def _strict_object_pairs_265_0004(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj




def project(fields):
    def u64(name):
        value = fields[name]
        if type(value) is not int or not 0 <= value < 1 << 64:
            raise ValueError(name + ' must be a u64')
        return value.to_bytes(8, 'little')

    dvpd = fields['dvpd']
    if type(dvpd) is not float or not math.isfinite(dvpd):
        raise ValueError('dvpd must be finite binary64; nonfinite checkpoint admission is unproved')
    if type(fields['oaw']) is not bool:
        raise ValueError('oaw must be a boolean')
    return [
        ((8, 3), struct.pack('<d', dvpd)),
        ((8, 11, 0), u64('bal')),
        ((8, 11, 1), b''),
        ((8, 12), u64('last_pruned_deposit_block_number')),
        ((8, 13), bytes([fields['oaw']])),
    ]


if __name__ == '__main__':
    fields = json.load(sys.stdin, object_pairs_hook=_strict_object_pairs_265_0004)
    print(json.dumps([{'path': path, 'preimage_hex': raw.hex()} for path, raw in project(fields)], indent=2))
