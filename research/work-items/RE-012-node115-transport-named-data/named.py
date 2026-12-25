"""Data that transport functions of node #115 name, taken from the objects of their rebuilds.

Extends data.py of RE-006-node115-transport-4of4-dec24-data-wave1 (extents, slot check, verdicts, controls, shard) by
  - .data, so the statics that the functions read are compared too
  - constants and statics that another codegen unit of the same build defines (hidden symbols after ThinLTO)
  - Locations of a second build (DONORS) for a field whose own build uses another release of the same crate
  - sections that hold one pointer only: they are joined to a section that touches them
Every slot records whether the function or constant that the compiled pointer names was found equal at the #115 address
('compiled') or the address is only read from .rela.dyn ('target'); 'target' slots must name a registered window.
"""
from pathlib import Path
import struct
import sys

ROOT = next(p for p in Path(__file__).resolve().parents if (p / 'AGENTS.md').is_file())
WI = ROOT / 'research/work-items'
sys.path.insert(0, str(WI / 'RE-006-node115-transport-4of4-dec24-data-wave1'))
import data  # noqa: E402

placer, uc, require = data.placer, data.uc, data.require
data.DATA = ('.rodata', '.data.rel.ro', '.data')


def matches(image, build, start):
    """Compiled functions whose code equals the #115 function outside its relocation fields."""
    size = image.target.fdes[start]['end'] - start
    code = image.target.body(start, size)
    for obj in build.objects:
        for _, sec, offset, have in obj.functions():
            if have == size:
                body, fields = obj.body(sec, offset, size)
                if uc.same_code(body, fields, code) and obj.relaxed(sec, offset, body, code):
                    yield obj, sec, offset, size, code


def extent(image, build, start, match, at, field):
    """One item for the relocation field at `at` of the matched function, or the reason why there is none."""
    obj, sec, offset, size, code = match
    kind, index, add = field
    name, what, owner, value, length = obj.syms[index]
    home, where = obj, at - offset
    if owner == 0:
        found = build.find(obj.text(name))
        if not found:
            return None, 'undefined ' + obj.text(name)
        home, owner, value, length, what = found
    if not 0 < owner < len(home.sh) or not home.section_name(owner).startswith(data.DATA):
        return None, None
    first, last = data.piece(home, owner, value, length, what, add)
    base = start + where + struct.unpack_from('<i', code, where)[0] - add - value + first
    raw, slots, names, basis, tables = bytearray(home.section(owner)[first:last]), [], [], [], False
    label = home.section_name(owner)
    if not raw or image.section(base, len(raw)) is None:
        return None, f'{label}: placed outside the data sections'
    for place, (how, to, plus) in sorted(home.relocations(owner).items()):
        if not first <= place < last:
            continue
        inside, target = place - first, home.syms[to]
        if how == placer.PC32 and home is obj and target[2] == sec:
            tables = True
            raw[inside:inside + 4] = struct.pack('<i', start - offset + target[3] + plus - base - inside)
        elif how == placer.ABS64 and base + inside in image.pointer:
            goal = image.pointer[base + inside]
            slots.append({'offset': inside, 'kind': data.RELATIVE, 'width': 8, 'addend': goal})
            names.append(data.slot_name(home, to, plus))
            basis.append('compiled' if data.slot_equal(image, build, home, to, plus, goal) else 'target')
        else:
            return None, f'{label}+{inside:#x}: relocation {how} without a counterpart'
    starts = []
    if tables:
        starts = sorted({obj.syms[i][3] + (plus + 4 if obj.syms[i][1] == placer.SECTION else 0) - first
                         for a, (how, i, plus) in obj.relocations(sec).items()
                         if offset <= a < offset + size and how == placer.PC32 and obj.syms[i][2] == owner})
    item = {'address': base, 'size': len(raw), 'section': image.section(base, len(raw)),
            'kind': 'jump table' if tables else 'pointers' if slots else 'bytes', 'window': hex(start), 'field': where,
            'operand': base - first + value + add, 'body': raw.hex(), 'relocations': slots, 'names': names,
            'basis': basis, 'tables': starts, 'input': data.slot_name(home, index, 0) if home is obj else
            data.slot_name(obj, index, 0)}
    if image.read(base, len(raw)) != raw:
        return item, 'bytes differ'
    return item, None


def location_key(obj, sec, first, build):
    """(path, line, column) of a compiled 24-byte panic location."""
    raw, rel = obj.section(sec)[first:first + 24], obj.relocations(sec).get(first)
    if len(raw) != 24 or not rel or rel[0] != placer.ABS64:
        return None
    _, to, plus = rel
    name, kind, owner, value, _ = obj.syms[to]
    if owner == 0:
        found = build.find(obj.text(name))
        if not found:
            return None
        obj, owner, value, _, kind = found
    size, line, column = struct.unpack_from('<QII', raw, 8)
    return obj.section(owner)[value + plus:value + plus + size], line, column


def locations(build):
    """Every compiled panic location of a build: (path, line, column) -> its 24 bytes."""
    out = {}
    for obj in build.objects:
        for sec in range(1, len(obj.sh)):
            if obj.section_name(sec).startswith('.data.rel.ro'):
                for at in list(obj.relocations(sec)):
                    key = location_key(obj, sec, at, build)
                    if key and key[0].endswith(b'.rs') and 0 < key[1] and 0 < key[2]:
                        out[key] = bytes(obj.section(sec)[at:at + 24])
    return out


def donated(image, item, donor):
    """The donor's location that #115 holds where this build names a location of another release."""
    if item['size'] != 24 or len(item['relocations']) != 1 or item['relocations'][0]['offset']:
        return None
    size, line, column = struct.unpack_from('<QII', image.read(item['address'], 24), 8)
    path = item['relocations'][0]['addend']
    if not 0 < size < 300 or image.section(path, size) != '.rodata':
        return None
    raw = donor.get((image.read(path, size), line, column))
    return raw and dict(item, body=raw.hex(), basis=['compiled'], names=[f'{line}:{column}'])


def items(image, build, starts, donor=None):
    """(address -> item, notes) for the given #115 functions."""
    found, notes = {}, []
    for start in starts:
        hits = 0
        for match in matches(image, build, start):
            hits += 1
            obj, sec, offset, size, _ = match
            for at, field in sorted(obj.relocations(sec).items()):
                if not offset <= at < offset + size or field[0] != placer.PC32:
                    continue
                item, why = extent(image, build, start, match, at, field)
                if item and why and donor:
                    item = donated(image, item, donor)
                    why = None if item else why
                if why:
                    notes.append((start, at - offset, item and item['address'], why))
                    continue
                if not item:
                    continue
                have, key = found.get(item['address']), (item['window'], item['field'])
                rank = item['basis'].count('target'), -item['size']
                if not have or (*rank, key) < (have['basis'].count('target'), -have['size'],
                                               (have['window'], have['field'])):
                    found[item['address']] = item
        if not hits:
            notes.append((start, None, None, 'no compiled function has its code'))
    return found, notes


def join(rows):
    """Merge an item that is one pointer and nothing else with the item that touches it."""
    out = []
    for row in sorted(rows, key=lambda r: r['address']):
        row = dict(row, parts=[row['size']])
        bare = row['size'] == 8 * len(row['relocations'])
        last = out[-1] if out else None
        if last and last['address'] + last['size'] == row['address'] and last['section'] == row['section'] and \
                (bare or last['size'] == 8 * len(last['relocations'])):
            at = last['size']
            last.update(size=at + row['size'], body=last['body'] + row['body'], names=last['names'] + row['names'],
                        basis=last['basis'] + row['basis'], parts=last['parts'] + row['parts'],
                        harness=last['harness'] + row['harness'], relocations=last['relocations'] + [
                            dict(r, offset=r['offset'] + at) for r in row['relocations']])
        else:
            out.append(row)
    return out
