#!/usr/bin/env python3
"""Bind all five known direct checked-read32 calls to their immediate result paths.

Static byte contracts only: no native execution, source type recovery or claims
about the behavior of subsequent callees.
"""
import argparse
import json
from pathlib import Path
import struct

import node115_checked_read32 as leaf
from elf_index import sections
from fde_extents import eh_frame_records

ROOT = Path(__file__).resolve().parents[1]
MASK64 = (1 << 64) - 1

# The two complete wrappers differ only in the displacement of the direct call.
WRAPPER_PREFIX = '534883ec504889fb488d7c2428'
WRAPPER_SUFFIX = (
    '807c2428017522488d4424070f104424300f104c2440'
    '0f114c24170f11442407b101ba08000000eb1d'
    '0f104424290f104c24390f294c24100f2904244889e0'
    'ba0100000031c90f10000f1048100f114c13100f110413'
    '880b4889d84883c4505bc3'
)

# Selected caller windows transcribed from GNU objdump -d -w -Mintel.
# All intervals are half-open original ELF virtual addresses.
SPECS = (
    dict(site=0x4e04ea7, extent=(0x4e04e90, 0x4e04fb8), local=0,
         call='e884c5a100', test='803c24017520', success=0x4e04ed2,
         error_jump=(0x4e04ecd, 'e99e000000', 0x4e04f70),
         error_out=0, error_discriminator='zero qword at +32',
         next_call=(0x4e04ef4, 'e867fca100', 0x5824b60),
         windows=(
             (0x4e04ea4, '4889e7'),
             (0x4e04eb2, '0f104424080f104c24180f114424070f114c24170f114b100f1103e99e000000'),
             (0x4e04ed2, '0f104424010f104c24110f2904240f294c2410488d15641ad500488d7c24304c89f6'),
             (0x4e04f70, '31c0488943204889d84881c4880000005b415c415e415fc3'),
         )),
    dict(site=0x4e182ed, extent=(0x4e182e0, 0x4e18353), local=0x28,
         call='e83e91a000', test='807c2428017522', success=0x4e1831b,
         error_out=8, error_discriminator='byte 1 at +0', next_call=None,
         windows=((0x4e182e0, WRAPPER_PREFIX), (0x4e182f2, WRAPPER_SUFFIX))),
    dict(site=0x5434b3d, extent=(0x5434b30, 0x5434ba3), local=0x28,
         call='e8eec83e00', test='807c2428017522', success=0x5434b6b,
         error_out=8, error_discriminator='byte 1 at +0', next_call=None,
         windows=((0x5434b30, WRAPPER_PREFIX), (0x5434b42, WRAPPER_SUFFIX))),
    dict(site=0x5968dd8, extent=(0x5968d20, 0x5968f0e), local=8,
         call='e85386ebff', test='807c2408010f8593000000', success=0x5968e7b,
         error_jump=(0x5968dfc, 'e9c2000000', 0x5968ec3),
         error_out=8, error_discriminator='qword 0x8000000000000001 at +0',
         next_call=(0x5968e97, 'e8d4d547ff', 0x4de6470),
         windows=(
             (0x5968dd0, '488d7c24084c89f6'),
             (0x5968de8, '0f104424100f104c24200f114424670f114c2477e9c2000000'),
             (0x5968e7b, '0f104424090f104c24190f294424600f294c2470488d7c24084c89f6'),
             (0x5968ec3, '0f114b180f114308eb8c'),
             (0x5968e59, '48b801000000000000804889034889d84881c4b80000005b415c415d415e415f5dc3'),
         )),
    dict(site=0x5ad0abc, extent=(0x5ad0aa0, 0x5ad0d84), local=0x28,
         call='e86f09d5ff', test='807c242801751f', success=0x5ad0ae7,
         error_jump=(0x5ad0ae2, 'e979010000', 0x5ad0c60),
         error_out=8, error_discriminator='qword 0x8000000000000001 at +0',
         next_call=(0x5ad0b10, 'e89b50d5ff', 0x5825bb0),
         windows=(
             (0x5ad0ab7, '488d7c2428'),
             (0x5ad0ac8, '0f104424300f104c24400f118424c70000000f118c24d7000000e979010000'),
             (0x5ad0ae7, '0f104424290f104c24390f298424c00000000f298c24d0000000488d15c8b495ff488d7c24704c89f6'),
             (0x5ad0c60, '0f114b180f11430848b801000000000000804889034889d84881c4780100005b415c415d415e415f5dc3'),
         )),
)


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


def jne_target(address, instruction):
    """Decode the short or rel32 JNE at the end of the tag-test window."""
    # address is an ELF virtual address (a qword) and instruction is
    # the exact tag-test window bytes: a bool/int-subclass/wide or
    # negative address, a bytearray window, or a truncated window
    # must refuse rather than spell a target outside the qword
    # address space or crash raw on the suffix loads.
    if type(address) is not int or not 0 <= address <= MASK64:
        raise ValueError('JNE address must be an exact qword')
    if type(instruction) is not bytes or len(instruction) < 2:
        raise ValueError('Expected JNE')
    # A tag-test window is the 5-byte cmp plus the JNE: 7 bytes
    # for the short form, 11 for rel32 (a bare JNE is 2 or 6).
    # Checking the short form first misdecoded a rel32 window
    # whose displacement carries 0x75 at byte -2 (for example
    # disp32 0x00750000) as a short jump with disp8 0x00, landing
    # the branch megabytes from its real target. The rel32 form
    # wins at its own lengths; the short form keeps the rest.
    if (len(instruction) == 6 or len(instruction) >= 11) and (
            instruction[-6:-4] == b'\x0f\x85'):
        target = address + len(instruction) + struct.unpack('<i', instruction[-4:])[0]
    elif instruction[-2] == 0x75:
        target = address + len(instruction) + struct.unpack('b', instruction[-1:])[0]
    elif len(instruction) >= 6 and instruction[-6:-4] == b'\x0f\x85':
        target = address + len(instruction) + struct.unpack('<i', instruction[-4:])[0]
    else:
        raise ValueError('Expected JNE')
    if not 0 <= target <= MASK64:
        raise ValueError('JNE target must be an exact qword')
    return target


def checked_window(data, text, extent, address, expected):
    if type(expected) is not str:
        raise ValueError('checked_window requires exact str expected')
    try:
        expected.encode('utf-8')
    except UnicodeEncodeError:
        raise ValueError('checked_window expected must be UTF-8 text') from None
    raw = bytes.fromhex(expected)
    start, end = extent
    if not start <= address < address + len(raw) <= end:
        raise ValueError('Window outside caller FDE')
    offset = text['offset'] + address - text['address']
    if data[offset:offset + len(raw)] != raw:
        raise ValueError(f'Instruction mismatch at {address:#x}')
    return {'va': address, 'file_offset': offset, 'bytes': raw.hex()}


def collect(data):
    # Reuse the independently established leaf and its full-text direct-call census.
    root = leaf.extract(data)
    secs = sections(data)
    text = next(s for s in secs if s['name'] == '.text')
    _, fdes = eh_frame_records(data, secs)
    if [r['site'] for r in root['raw_direct_branches_to_entry']] != [s['site'] for s in SPECS]:
        raise ValueError('Caller census differs')
    rows = []
    for spec in SPECS:
        site, extent = spec['site'], spec['extent']
        owners = [f for f in fdes if f['start'] <= site < f['end']]
        if len(owners) != 1 or (owners[0]['start'], owners[0]['end']) != extent:
            raise ValueError(f'Caller FDE mismatch at {site:#x}')
        call = checked_window(data, text, extent, site, spec['call'])
        test = checked_window(data, text, extent, site + 5, spec['test'])
        if leaf.direct_target(site, bytes.fromhex(call['bytes'])) != leaf.START:
            raise ValueError('Wrong leaf destination')
        branch = jne_target(site + 5, bytes.fromhex(test['bytes']))
        if branch != spec['success']:
            raise ValueError('Wrong tag branch destination')
        windows = [checked_window(data, text, extent, va, raw) for va, raw in spec['windows']]
        error_jump = None
        if 'error_jump' in spec:
            va, raw, destination = spec['error_jump']
            error_jump = checked_window(data, text, extent, va, raw)
            if leaf.direct_target(va, bytes.fromhex(raw)) != destination:
                raise ValueError('Wrong error-transfer destination')
            error_jump['target'] = destination
        continuation = None
        if spec['next_call']:
            va, raw, destination = spec['next_call']
            continuation = checked_window(data, text, extent, va, raw)
            if leaf.direct_target(va, bytes.fromhex(raw)) != destination:
                raise ValueError('Wrong continuation destination')
            continuation['target'] = destination
        rows.append({
            'site': site, 'fde': owners[0], 'call': call, 'tag_test': test,
            'local_output_rsp_offset': spec['local'], 'non_error_branch': branch,
            'error_copy': {'source': [8, 40], 'destination': [spec['error_out'], spec['error_out'] + 32],
                           'discriminator': spec['error_discriminator']},
            'success_copy_source': [1, 33],
            'error_jump': error_jump, 'continuation': continuation, 'windows': windows,
        })
    return {'target_sha256': root['target_sha256'], 'coordinate': 'ELF virtual address',
            'helper': leaf.START, 'direct_calls': rows,
            'limitations': ['Direct rel32 census only; no indirect-call completeness claim.',
                            'Error windows include bytes not initialized by the leaf.',
                            'Non-wrapper success paths stop at the next call; no callee semantics claimed.']}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, default=leaf.TARGET)
    parser.add_argument('--out', required=True, type=Path)
    args = parser.parse_args()
    result = collect(args.binary.read_bytes())
    args.out.write_text(_exact_json_text(result, indent=2) + '\n')
    print(f"Verified {len(result['direct_calls'])} direct callers against node #115")


if __name__ == '__main__':
    main()
