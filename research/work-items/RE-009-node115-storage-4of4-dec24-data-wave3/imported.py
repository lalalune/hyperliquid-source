"""Data that a compiled function names in the object of another crate, over data.py of the first transport data wave.

items() of data.py compares a constant only if the object of the function defines it. With thin LTO a function can name a
constant of another object, most often a panic location of the crate whose code was inlined. Here such a symbol is looked
up in all objects of the program. The comparison is the same: every byte, and what each pointer names.
"""
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-006-node115-transport-4of4-dec24-data-wave1'))
import data  # noqa: E402

placer, uc, own = data.placer, data.uc, data.items


def constant(image, build, owner, base):
    """(bytes, slots, names) of a compiled constant if #115 has it at base, or None."""
    obj, sec, value, size, _ = owner
    if not size or not obj.section_name(sec).startswith(data.DATA) or image.section(base, size) is None:
        return None
    raw, slots, names = bytearray(obj.section(sec)[value:value + size]), [], []
    for place, (how, to, plus) in sorted(obj.relocations(sec).items()):
        if not value <= place < value + size:
            continue
        goal = image.pointer.get(base + place - value)
        if how != placer.ABS64 or goal is None or not data.slot_equal(image, build, obj, to, plus, goal):
            return None
        slots.append({'offset': place - value, 'kind': data.RELATIVE, 'width': 8, 'addend': goal})
        names.append(data.slot_name(obj, to, plus))
    covered = {i for s in slots for i in range(s['offset'], s['offset'] + 8)}
    return (raw, slots, names) if image.read(base, size) == raw and len(covered) < size else None


def items(image, build, starts):
    """The items of data.py, and those that the same functions name in other objects."""
    found, sizes = own(image, build, starts), {}
    for start in starts:
        sizes.setdefault(image.target.fdes[start]['end'] - start, []).append(start)
    for obj in build.objects:
        for _, sec, offset, size in obj.functions():
            for start in sizes.get(size, ()):
                body, fields = obj.body(sec, offset, size)
                code = image.target.body(start, size)
                if not (uc.same_code(body, fields, code) and obj.relaxed(sec, offset, body, code)):
                    continue
                for at, (kind, index, add) in sorted(obj.relocations(sec).items()):
                    name, _, shndx, _, _ = obj.syms[index]
                    owner = build.find(obj.text(name)) if name and not shndx else None
                    if not offset <= at < offset + size or kind != placer.PC32 or not owner:
                        continue
                    field = at - offset
                    base = start + field + struct.unpack_from('<i', code, field)[0] - add
                    same = constant(image, build, owner, base)
                    key = hex(start), field
                    if not same or base in found and (found[base]['window'], found[base]['field']) <= key:
                        continue
                    raw, slots, names = same
                    found[base] = {
                        'address': base, 'size': len(raw), 'section': image.section(base, len(raw)),
                        'kind': 'pointers' if slots else 'bytes', 'window': hex(start), 'field': field,
                        'operand': base + add, 'body': raw.hex(), 'relocations': slots, 'names': names, 'tables': []}
    return found


data.items = items
