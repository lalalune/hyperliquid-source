#!/usr/bin/env python3
"""Reproduce inventories for the active node and optional analysis fixture.

The comparison is the gate: ``make reproduce`` regenerates each inventory
with ``tools/legacy/inv.py`` and requires it to match the imported record
under ``research/imported/``. Both sides therefore pass through one
validated reader enforcing the writer's contract, instead of plain
``json.loads`` equality -- which conflates ``true`` with ``1`` and ``1.0``
with ``1`` (so ``has_symtab: 0`` or a float ``file_size`` reproduced
cleanly), silently drops duplicate keys (a shadowed first value never
reached the comparison), accepts the non-JSON constants
``NaN``/``Infinity``, and passes two equally empty or equally malformed
documents. Valid inventories are returned unchanged and still compare
equal exactly when every value matches with its exact JSON type.
"""
from pathlib import Path
import json
import math
import re
import subprocess
import sys


def _exact_float(value):
    # float() accepts underscore, surrounding-whitespace and
    # nan/inf spellings ('1_0', ' 1.5 ', 'nan'), so a respelled
    # numeric field reads as a value it does not spell, or as a
    # non-finite value no evidence writer emitted. Evidence
    # numbers are exact ASCII decimal strings; anything else
    # refuses.
    if type(value) is bool:
        raise TypeError('bool is not a numeric field')
    if type(value) is str:
        text = value[1:] if value[:1] in ('+', '-') else value
        mantissa, sep, exponent = text.lower().partition('e')
        digits = mantissa.replace('.', '', 1)
        if (not digits or any(c not in '0123456789' for c in digits)
                or mantissa.count('.') > 1
                or (sep and (not exponent.lstrip('+-')
                             or any(c not in '0123456789'
                                    for c in exponent.lstrip('+-'))))):
            raise ValueError('numeric text is not an exact decimal spelling')
    return float(value)


root = Path(__file__).resolve().parents[1]

# Fields tools/legacy/inv.py writes for every ELF, and the conditional
# fields it writes only when the corresponding section is present.
# elf_type/machine fall back to the raw ELF header integer when the value
# is not one of the writer's named cases.
_REQUIRED = {
    'file_size': 'count',
    'elf_type': 'name-or-code',
    'machine': 'name-or-code',
    'entry': 'hex',
    'sections': 'counts',
    'has_symtab': 'bool',
    'debug_sections': 'names',
    'git_build_stamps': 'names',
    'rustc_commits': 'names',
    'source_roots': 'names',
    'first_party_crates': 'counts',
    'first_party_files': 'name-lists',
    'vendored_crates': 'name-lists',
    'forked_crates': 'counts',
    'std_deps': 'name-lists',
    'registry_crates': 'name-lists',
}
_OPTIONAL = {
    'comment': 'names',
    'build_id': 'hex-digits',
    'needed': 'names',
    'dynsym_count': 'count',
    'fde_count_eh_frame_hdr': 'count',
    'eh_frame_hdr_encodings': 'hex-list',
}
_HEX = re.compile(r'0x[0-9a-f]+\Z')
_HEX_DIGITS = re.compile(r'[0-9a-f]+\Z')


def _fail(source, detail):
    raise ValueError(f'Invalid inventory {source}: {detail}')


def _check(kind, value, source, field):
    """Refuse one field that the inventory writer could not have emitted."""
    if kind == 'bool':
        valid = type(value) is bool
    elif kind == 'count':
        valid = type(value) is int and value >= 0
    elif kind == 'name-or-code':
        # The fallback is the raw ELF header field: a u16, so a
        # negative or wider integer is not a writer spelling.
        valid = ((type(value) is str and bool(value))
                 or (type(value) is int and 0 <= value <= 0xFFFF))
    elif kind == 'hex':
        # hex() spelling: no leading zeros past the value itself.
        valid = (type(value) is str and bool(_HEX.match(value))
                 and value == hex(int(value, 16)))
    elif kind == 'hex-digits':
        # A build-id is bytes spelled in hex: an even digit count.
        valid = (type(value) is str and bool(_HEX_DIGITS.match(value))
                 and len(value) % 2 == 0)
    elif kind == 'names':
        valid = type(value) is list and all(type(item) is str for item in value)
    elif kind == 'hex-list':
        valid = (type(value) is list
                 and all(type(item) is str and _HEX.match(item)
                         and item == hex(int(item, 16)) for item in value))
    elif kind == 'counts':
        valid = (type(value) is dict and all(
            type(key) is str and key and type(count) is int and count >= 0
            for key, count in value.items()))
    elif kind == 'name-lists':
        valid = (type(value) is dict and all(
            type(key) is str and key and type(names) is list
            and all(type(name) is str for name in names)
            for key, names in value.items()))
    else:  # pragma: no cover - the tables above are closed
        raise AssertionError(kind)
    if not valid:
        _fail(source, f'{field} is not a valid {kind}: {value!r}')


def validate_inventory(value, source):
    """Return ``value`` if it is an inventory the writer could have made.

    Unknown fields are tolerated for forward compatibility -- they still
    take part in the exact comparison -- but every field the writer is
    known to emit must carry its exact type, and the always-written
    fields must all be present, so two equally truncated documents no
    longer reproduce each other.
    """
    if type(value) is not dict:
        _fail(source, f'top level is {type(value).__name__}, not an object')
    for field, kind in _REQUIRED.items():
        if field not in value:
            _fail(source, f'missing {field}')
        _check(kind, value[field], source, field)
    if value['file_size'] == 0:
        _fail(source, 'file_size is zero')
    for field, kind in _OPTIONAL.items():
        if field in value:
            _check(kind, value[field], source, field)
    return value


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f'duplicate key: {key}')
        result[key] = value
    return result


def _finite_float(text):
    value = _exact_float(text)
    if not math.isfinite(value):  # e.g. 1e999 overflows to inf
        raise ValueError(f'non-finite number: {text}')
    return value


def _reject_constant(text):
    raise ValueError(f'non-JSON constant: {text}')


def load_inventory(path):
    """Read one inventory file through the validated reader."""
    path = Path(path)
    try:
        text = path.read_bytes().decode('utf-8')
        value = json.loads(text, object_pairs_hook=_unique_object,
                           parse_float=_finite_float,
                           parse_constant=_reject_constant)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as error:
        _fail(path, str(error))
    return validate_inventory(value, path)


def inventories_equal(left, right):
    """Exact JSON equality: ``1``, ``1.0`` and ``true`` are distinct."""
    if type(left) is not type(right):
        return False
    if type(left) is dict:
        return (left.keys() == right.keys()
                and all(inventories_equal(left[key], right[key]) for key in left))
    if type(left) is list:
        return (len(left) == len(right)
                and all(inventories_equal(a, b) for a, b in zip(left, right)))
    return left == right


def main():
    out = root / 'work/reproduced'
    out.mkdir(parents=True, exist_ok=True)
    subprocess.run([sys.executable, str(root / 'tools/artifacts.py'), 'verify'],
                   check=True)
    for relative, name in [('artifacts/node/115/hl-node', 'hl-node-115'),
                           ('artifacts/visor/captured/hl-visor', 'hl-visor')]:
        path = out / f'{name}.inventory.json'
        result = subprocess.run(
            [sys.executable, '-I', str(root / 'tools/legacy/inv.py'),
             str(root / relative), str(path)], capture_output=True, check=True)
        (out / f'{name}.stdout').write_bytes(result.stdout)
        (out / f'{name}.stderr').write_bytes(result.stderr)
        expected = root / f'research/imported/{name}.inventory.json'
        if not inventories_equal(load_inventory(path), load_inventory(expected)):
            raise ValueError(f'Inventory differs: {name}')
        print(f'Reproduced {name} inventory.')


if __name__ == '__main__':
    main()
