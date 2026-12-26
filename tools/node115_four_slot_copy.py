#!/usr/bin/env python3
"""Bind one #115 leaf from ELF bytes, without executing or disassembling it."""
import argparse
import hashlib
import json
import mmap
from pathlib import Path
import struct

from elf_index import sections
from fde_extents import eh_frame_records

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x50b4950, 0x50b498a
FDE, CIE = 0xf4eb80, 0xca6ed8  # checked against parsed records below
SLOT = 0x649f2b8

# Exact instruction forms, with immediate fields decoded and checked separately.
# This deliberately rejects encodings other than the observed forms.
FORMS = [
 ('488b4730', 'mov rax, [rdi+0x30]'),
 ('488d48fc', 'lea rcx, [rax-4]'),
 ('4881f9fb030000', 'cmp rcx, 0x3fb'),
 ('7726', 'ja 0x50b4987'),
 ('488d4801', 'lea rcx, [rax+1]'),
 ('488b5728', 'mov rdx, [rdi+0x28]'),
 ('48c1e005', 'shl rax, 5'),
 ('0f10440280', 'movups xmm0, [rdx+rax-0x80]'),
 ('0f104c0290', 'movups xmm1, [rdx+rax-0x70]'),
 ('0f114c0210', 'movups [rdx+rax+0x10], xmm1'),
 ('0f110402', 'movups [rdx+rax], xmm0'),
 ('48894f30', 'mov [rdi+0x30], rcx'),
 ('31c0', 'xor eax, eax'),
 ('c3', 'ret'),
 ('b02d', 'mov al, 0x2d'),
 ('c3', 'ret'),
]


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


def _bytes_like(value, name):
    # Exact buffer only: a bytes/bytearray subclass spells the
    # buffer through its own __len__/__getitem__ instead of the
    # raw slot bytes the movups pair copies.
    # A strided or multi-dimensional view spells the slot/body
    # by compaction: bytes() gathers every second byte into a
    # 32-byte slot (or instruction body) that exists nowhere
    # contiguous in the buffer. Wide-format contiguous views
    # keep measuring in underlying bytes, as pinned.
    if type(value) not in (bytes, bytearray, memoryview) or (
            type(value) is memoryview and (value.ndim != 1
                                           or not value.c_contiguous)):
        raise ValueError(f"{name} must be a byte buffer")
    return bytes(value)


def _exact(value, bits, name):
    if type(value) is not int:
        raise ValueError(f"{name} must be an exact {bits}-bit integer")
    return value & ((1 << bits) - 1)


def decode(body):
    """Strictly match each entire instruction and validate the sole branch target."""
    body = _bytes_like(body, "body")
    pos = 0
    rows = []
    for raw, text in FORMS:
        code = bytes.fromhex(raw)
        if body[pos:pos + len(code)] != code:
            raise ValueError('instruction encoding changed at %#x' % (START + pos))
        if code[0] == 0x77 and START + pos + 2 + struct.unpack('b', code[1:])[0] != 0x50b4987:
            raise ValueError('branch target changed')
        rows.append({'address': START + pos, 'bytes': code.hex(), 'instruction': text})
        pos += len(code)
    if pos != len(body):
        raise ValueError('incomplete instruction coverage')
    return rows


def direct_refs(data, text, target=START):
    """Scan every byte, including unaligned bytes; candidates are not proven callers."""
    if type(data) is memoryview:
        # A strided view would be scanned as gathered bytes:
        # candidate addresses would name offsets in a byte
        # string that exists nowhere in the image.
        if data.ndim != 1 or not data.c_contiguous:
            raise ValueError('data must be a contiguous byte buffer')
        data = bytes(data)
    elif type(data) not in (bytes, bytearray, mmap.mmap):
        # Exact buffers only, as in _bytes_like above: a
        # bytes/bytearray subclass spells the image through its
        # own find/__len__, so candidate addresses would name
        # offsets in bytes it never held, and a str/list image
        # crashed raw in find instead of refusing. The mmap
        # inspect() hands in stays readable.
        raise ValueError('data must be a contiguous byte buffer')
    if type(text) is not dict:
        # A dict subclass spells the text geometry through its
        # own __getitem__ instead of the section record.
        raise ValueError('text must carry offset/size/address')
    try:
        offset = _exact(text['offset'], 64, 'offset')
        size = _exact(text['size'], 64, 'size')
        address = _exact(text['address'], 64, 'address')
    except (KeyError, TypeError):
        raise ValueError('text must carry offset/size/address')
    target = _exact(target, 64, 'target')
    lo, hi = offset, offset + size
    # The scan reads a rel32 at p+1..p+5 for every opcode hit.
    # A span running past the image lets find() clamp to the
    # buffer end and unpack_from then crashes raw with
    # struct.error instead of refusing the out-of-image span.
    if hi > len(data):
        raise ValueError('text span outside data')
    out = []
    for opcode in (b'\xe8', b'\xe9'):
        p = lo
        while True:
            p = data.find(opcode, p, hi - 4)
            if p < 0:
                break
            va = address + p - lo
            dest = va + 5 + struct.unpack_from('<i', data, p + 1)[0]
            if dest == target:
                out.append({'address': va, 'opcode': opcode.hex(), 'target': dest})
            p += 1
    return sorted(out, key=lambda x: x['address'])


def inspect(data, authenticate=True):
    if authenticate and hashlib.sha256(data).hexdigest() != SHA:
        raise ValueError('node #115 digest mismatch')
    secs = sections(data)
    text = next(s for s in secs if s['name'] == '.text')
    if (text['address'], text['size'], text['offset'], text['flags']) != (0x1419300, 0x4fd7700, 0x1418300, 6):
        raise ValueError('unexpected text geometry')
    cies, fdes = eh_frame_records(data, secs)
    matching = [f for f in fdes if f['start'] == START]
    if matching != [{'fde': FDE, 'cie': CIE, 'start': START, 'end': END, 'lsda': None}]:
        raise ValueError('FDE changed')
    cie = cies[CIE]
    if cie['augmentation'] != 'zR' or cie['fde_encoding'] != 0x1b:
        raise ValueError('CIE changed')
    off = text['offset'] + START - text['address']
    body = bytes(data[off:off + END - START])
    instructions = decode(body)
    padding = bytes(data[off + len(body):off + len(body) + 6])
    if padding != b'\xcc' * 6:
        raise ValueError('padding changed')
    # The relocation is a RELA record: r_offset, r_info, signed addend.
    rela = next(s for s in secs if s['name'] == '.rela.dyn')
    matches = []
    for p in range(rela['offset'], rela['offset'] + rela['size'], 24):
        dest, info, addend = struct.unpack_from('<QQq', data, p)
        if dest == SLOT:
            matches.append((info, addend))
    if matches != [(8, START)]:
        raise ValueError('relative relocation target changed')
    callers = direct_refs(data, text)
    return {'target_sha256': SHA, 'window': {'start': START, 'end': END,
            'file_offset': off, 'size': len(body), 'body_sha256': hashlib.sha256(body).hexdigest(),
            'fde': matching[0], 'cie_augmentation': cie['augmentation'], 'padding_hex': padding.hex()},
            'instructions': instructions, 'callees': [], 'direct_rel32_candidates': callers,
            'relocation': {'slot': SLOT, 'type': 'R_X86_64_RELATIVE', 'addend': START},
            'rule': {'minimum_index': 4, 'maximum_index': 1023, 'slot_size': 32,
                     'source_slots_back': 4, 'failure_al': 45, 'success_al': 0}}


def model(index, slots):
    """Independent raw-slot model; returns status and updated list without mutation."""
    if type(index) is not int:
        raise ValueError('index must be u64')
    # Index is the qword at [rdi+0x30] (mov rax,[rdi+0x30]):
    # read it at native qword width.
    index &= (1 << 64) - 1
    # The slot range is the exact list: list(slots) iterated a
    # string/dict/generator/tuple or list subclass into slots
    # the [rdi+0x28] range never held.
    if type(slots) is not list:
        raise ValueError('slots must be an exact list')
    result = list(slots)
    if index < 4 or index > 1023:
        return 45, index, result
    if len(result) <= index:
        raise ValueError('need complete 32-byte slots through index')
    # Only the source slot four back is read (two 16-byte movups);
    # every other slot, including the overwritten destination, is
    # unread. The source is 32 raw bytes, measured in underlying
    # bytes for multi-byte-format memoryviews.
    source = _bytes_like(result[index - 4], 'source slot')
    if len(source) != 32:
        raise ValueError('need complete 32-byte slots through index')
    result[index] = source
    return 0, index + 1, result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', required=True, type=Path)
    parser.add_argument('--target', default=TARGET, type=Path)
    args = parser.parse_args()
    with args.target.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
        record = inspect(data)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / 'records.json').write_text(_exact_json_text(record, indent=2) + '\n')


if __name__ == '__main__':
    main()
