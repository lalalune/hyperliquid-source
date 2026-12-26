#!/usr/bin/env python3
"""Verify one node #115 chain-codec caller's literal key and call context."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
from fde_extents import eh_frame_records

TARGET = ROOT / 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TEXT_SPANS = {
    0x240627b: '41807e1b01',  # cmp byte [r14+0x1b], 1; jne skips the selected writer path
    0x2406296: 'c60402b0',    # append MessagePack fixstr(16) marker
    0x24062ae: '0f1005dbf704fe',  # RIP-relative load of 16 key bytes
    0x24062b5: '0f110402',    # append the loaded 16 bytes at [rdx+rax]
    0x24062c7: 'e8b4e82600',  # direct call to 0x2674b80
}
CALL_SITE = 0x24062c7
CALL_TARGET = 0x2674b80
FDE_RANGE = (0x2406120, 0x24064e4)
KEY_VA = 0x455a90
KEY_BYTES = b'hyperliquidChain'


def _exact_json_value(value, path="$"):
    """Return value as an exact JSON value or refuse it.

    Evidence packets must not silently rewrite what the analysis
    produced: json.dumps by default emits the invalid JSON tokens
    NaN/Infinity, coerces non-string dict keys to strings (so 1 and
    True collide and one entry silently overwrites the other), and
    passes lone-surrogate escapes through to the packet file.  Only
    exact JSON values are accepted here; anything else is refused
    before any packet text is produced.
    """
    kind = type(value)
    if value is None or kind is bool or kind is int:
        return value
    if kind is float:
        if value != value or value in (float('inf'), float('-inf')):
            raise ValueError(
                "exact JSON packet refuses non-finite float at %s: %r"
                % (path, value))
        return value
    if kind is str:
        if any(0xD800 <= ord(ch) <= 0xDFFF for ch in value):
            raise ValueError(
                "exact JSON packet refuses lone surrogate at %s" % path)
        return value
    if kind is list or kind is tuple:
        return [_exact_json_value(item, "%s[%d]" % (path, index))
                for index, item in enumerate(value)]
    if kind is dict:
        exact = {}
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError(
                    "exact JSON packet refuses non-string key at %s: %r "
                    "(json.dumps would coerce it and colliding keys "
                    "would silently overwrite each other)" % (path, key))
            if any(0xD800 <= ord(ch) <= 0xDFFF for ch in key):
                raise ValueError(
                    "exact JSON packet refuses lone-surrogate key at %s"
                    % path)
            exact[key] = _exact_json_value(item, "%s.%s" % (path, key))
        return exact
    raise ValueError(
        "exact JSON packet refuses %s at %s: %r (it has no exact JSON "
        "form and must not be stringified into the packet)"
        % (kind.__name__, path, value))


def _exact_json_text(value, **kwargs):
    """json.dumps for evidence packets, with exactness enforced first.

    Well-formed packets render byte-for-byte as json.dumps rendered
    them; fabricated values are refused with ValueError instead of
    being written as invalid or lossy JSON.  A default= stringifier
    is dropped: after exact validation it could only mask a value
    that should have been refused.
    """
    kwargs.pop("default", None)
    kwargs["allow_nan"] = False
    return json.dumps(_exact_json_value(value), **kwargs)


def _pinned(name, expected):
    # TARGET_SHA256/KEY_BYTES/CALL_SITE are the pinned
    # digest, map key and call site: rebound, the digest
    # gate accepted another binary, a shortened key still
    # matched its first bytes and was reported as the
    # fixstr(16) key, or the span lookup crashed raw;
    # deleted fields were already refused.
    if type(globals().get(name)) is not type(expected) or \
            globals().get(name) != expected:
        raise ValueError("%s constant is not the pinned value" % name)


def _pinned_keys(name, keys):
    # TEXT_SPANS values are verified against the
    # binary, but a dropped span crashed raw on the
    # report read instead of refusing.
    value = globals().get(name)
    if type(value) is not dict or set(value) != keys:
        raise ValueError("%s constant is not the pinned value" % name)


def _require_fields(*names):
    for name in names:
        if name not in globals():
            raise ValueError("state is missing field %r" % name)


def extract(data):
    _require_fields('TARGET_SHA256', 'TEXT_SPANS', 'CALL_SITE', 'CALL_TARGET', 'FDE_RANGE', 'KEY_VA', 'KEY_BYTES', 'sections', 'eh_frame_records')
    _pinned('TARGET_SHA256', 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301')
    _pinned('CALL_SITE', 0x24062c7)
    _pinned('CALL_TARGET', 0x2674b80)
    _pinned('FDE_RANGE', (0x2406120, 0x24064e4))
    _pinned('KEY_VA', 0x455a90)
    _pinned('KEY_BYTES', b'hyperliquidChain')
    _pinned_keys('TEXT_SPANS', {0x240627b, 0x2406296, 0x24062ae,
                                0x24062b5, 0x24062c7})
    if type(data) is not bytes:
        raise ValueError('extract requires exact bytes binary')
    actual_hash = hashlib.sha256(data).hexdigest()
    if actual_hash != TARGET_SHA256:
        raise ValueError(f'target digest mismatch: {actual_hash}')
    secs = sections(data)
    text = [s for s in secs if s['name'] == '.text' and s['type'] != 8]
    if len(text) != 1:
        raise ValueError('expected one file-backed .text section')
    text = text[0]

    def section_bytes(name, va, size):
        matches = [s for s in secs if s['name'] == name and s['type'] != 8
                   and s['address'] <= va and va + size <= s['address'] + s['size']]
        if len(matches) != 1:
            raise ValueError(f'{va:#x}: no unique file-backed {name} mapping')
        row = matches[0]
        offset = row['offset'] + va - row['address']
        return data[offset:offset + size]

    for va, expected in TEXT_SPANS.items():
        if section_bytes('.text', va, len(bytes.fromhex(expected))).hex() != expected:
            raise ValueError(f'{va:#x}: instruction bytes changed')
    call = bytes.fromhex(TEXT_SPANS[CALL_SITE])
    destination = CALL_SITE + len(call) + struct.unpack('<i', call[1:])[0]
    if destination != CALL_TARGET:
        raise ValueError('serializer call target changed')
    rip_load = bytes.fromhex(TEXT_SPANS[0x24062ae])
    key_target = 0x24062ae + len(rip_load) + struct.unpack('<i', rip_load[3:])[0]
    if key_target != KEY_VA:
        raise ValueError(f'key reference changed: {key_target:#x}')
    observed_key = section_bytes('.rodata', KEY_VA, len(KEY_BYTES))
    if observed_key != KEY_BYTES:
        raise ValueError(f'key bytes changed: {observed_key!r}')
    _, fdes = eh_frame_records(data, secs)
    owners = [f for f in fdes if f['start'] <= CALL_SITE < f['end']]
    if len(owners) != 1 or (owners[0]['start'], owners[0]['end']) != FDE_RANGE:
        raise ValueError('caller FDE range changed or ambiguous')
    return {
        'target': {'release': 115, 'sha256': actual_hash, 'coordinate': 'ELF virtual address'},
        'caller': {'direct_call_site': CALL_SITE, 'call_bytes': call.hex(),
                   'codec_entry': CALL_TARGET,
                   'fde': {'start': owners[0]['start'], 'end': owners[0]['end']}},
        'selected_path': {'branch_instruction': 0x240627b,
                          'branch_bytes': TEXT_SPANS[0x240627b],
                          'condition': 'byte [r14+0x1b] equals 1 to fall through'},
        'map_key': {'marker_site': 0x2406296, 'marker_bytes': TEXT_SPANS[0x2406296],
                    'marker': 0xb0, 'fixstr_length': len(KEY_BYTES),
                    'load_site': 0x24062ae, 'load_bytes': rip_load.hex(),
                    'load_target': key_target, 'bytes_hex': observed_key.hex(),
                    'text': observed_key.decode('ascii')},
        'value_prefix_and_call': {'append_site': 0x24062b5,
                                  'append_bytes': TEXT_SPANS[0x24062b5],
                                  'codec_call_site': CALL_SITE},
        'limitations': ['One caller only; no complete call graph or claim of source-level struct '
                        'ownership.', 'No domain semantics for the key or serialized value are inferred.',
                        'The containing FDE is not claimed as a validated full source function.'],
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--binary', type=Path, default=TARGET)
    args = parser.parse_args()
    report = extract(args.binary.read_bytes())
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / 'records.json').write_text(_exact_json_text(report, indent=2) + '\n')
    print(f"verified call={report['caller']['direct_call_site']:#x} key={report['map_key']['text']}")


if __name__ == '__main__':
    main()
