"""Resolve the changed spot helper names to concrete rustc object definitions."""
from collections import defaultdict
from copy import deepcopy
from hashlib import sha256
import json
import re


def _edges(elf, section):
    rel = elf.get_section_by_name('.rela' + section.name)
    assert rel and rel['sh_info'] == elf.get_section_index(section.name)
    table = elf.get_section(rel['sh_link'])
    for r in rel.iter_relocations():
        yield (r['r_offset'], r['r_info_type'], r['r_addend']), table.get_symbol(r['r_info_sym'])


def _function(elf, sym):
    sec = elf.get_section(sym['st_shndx'])
    assert sec.name == '.text.' + sym.name and sec['sh_flags'] & 4
    assert sym['st_value'] == 0 and sym['st_size'] == sec.data_size > 0
    return sec


def _location(elf, symbol, function):
    # ThinLTO emits two allocation-library panic locations per dying_next.
    # Resolve each anonymous object and its single filename relocation.
    base, slot, _, unit = symbol.name.rsplit('.', 3)
    assert re.fullmatch(r'anon\.[0-9a-f]{32}', base) and slot in ('1', '2')
    assert symbol.name.endswith('.llvm.' + unit) and function.endswith('.llvm.' + unit)
    sec = elf.get_section(symbol['st_shndx'])
    assert symbol['st_value'] == 0 and symbol['st_size'] == sec.data_size == 24
    (field, filename), = _edges(elf, sec)
    assert field == (0, 1, 0) and filename.name == f'{base}.0.llvm.{unit}'
    path = elf.get_section(filename['st_shndx']).data()
    assert filename['st_value'] == 0 and filename['st_size'] == len(path)
    return [slot, sec.data().hex(), path.decode()]


def witnesses(objects, caller, section, offsets):
    """Pin actual helper bytes and outgoing RELA edges at the named PLT32 sites."""
    definitions = defaultdict(list)
    for elf in objects:
        for sym in elf.get_section_by_name('.symtab').iter_symbols():
            if sym['st_info']['type'] == 'STT_FUNC' and isinstance(sym['st_shndx'], int):
                definitions[sym.name].append((elf, sym))

    result = {}
    for (off, kind, addend), target in _edges(caller, section):
        if off not in offsets:
            continue
        assert (kind, addend) == (4, -4) and off not in result
        assert section.data()[off-1:off+4] == b'\xe8\0\0\0\0'
        if target['st_info']['type'] == 'STT_SECTION':
            assert target['st_info']['bind'] == 'STB_LOCAL' and target['st_value'] == 0
            label = caller.get_section(target['st_shndx']).name
            (owner, fn), = definitions[label.removeprefix('.text.')]
            assert owner is caller and target['st_shndx'] == fn['st_shndx']
        else:
            assert target['st_shndx'] == 'SHN_UNDEF' and target['st_info']['bind'] == 'STB_GLOBAL'
            label = target.name
            (owner, fn), = definitions[label]
            assert fn['st_info']['bind'] == 'STB_GLOBAL' and fn['st_other']['visibility'] == 'STV_HIDDEN'
        helper = _function(owner, fn)
        edges = []
        for field, referent in _edges(owner, helper):
            name = referent.name or owner.get_section(referent['st_shndx']).name
            if referent['st_info']['type'] == 'STT_OBJECT':
                name = _location(owner, referent, fn.name)
            elif re.search(r'(?:10par_extend|11swap_remove)17h[0-9a-f]{16}E$', name):
                # The remove wrapper is just a jump. Bind its actual destination,
                # and the parallel collector used by select, to the emitted code.
                (unit, callee), = definitions[name]
                name = [name[:-17], sha256(_function(unit, callee).data()).hexdigest()]
            edges.append([*field, name])
        result[off] = (label, sha256(helper.data()).hexdigest(),
                       sha256(json.dumps(edges, separators=(',', ':')).encode()).hexdigest())
    assert result.keys() == offsets.keys()
    return result


def encoded(report):
    return (json.dumps(report, indent=2) + '\n').encode()


def bind(report, observed, pins, archived_sha):
    """Only restore the archived name endings at proven call sites."""
    bound = deepcopy(report)
    route = 'relocations' in bound
    rows = bound['relocations' if route else 'source_rela']
    offset, symbol = ('offset', 'symbol') if route else (0, 3)
    forward, reverse, llvm_units = {}, {}, set()
    seen = set()
    for row in rows:
        off = row[offset]
        if off not in pins:
            continue
        assert off not in seen
        seen.add(off)
        actual, code, edges = observed[off]
        suffix, code_pin, edges_pin = pins[off]
        assert row[symbol] == actual and code == code_pin and edges == edges_pin
        if suffix.startswith('.llvm.'):
            match = re.fullmatch(r'(.+17h[0-9a-f]{16}E)\.llvm\.([1-9][0-9]{0,19})', actual)
            assert match and int(match[2]) < 2**64
            llvm_units.add(match[2])
        else:
            match = re.fullmatch(r'(\.text\._ZN.+)17h[0-9a-f]{16}E', actual)
            assert match
        old = match[1] + suffix
        assert forward.setdefault(actual, old) == old
        assert reverse.setdefault(old, actual) == actual
        row[symbol] = old
    assert seen == pins.keys() == observed.keys() and len(llvm_units) <= 1
    # This pins every retained negative, raw byte count, destination, RELA
    # field, CFI row, and symbol stem, including generics with identical names.
    assert sha256(encoded(bound)).hexdigest() == archived_sha
    return bound


def verify_report(report, observed, pins, archived_sha):
    print('Fresh report SHA-256', sha256(encoded(report)).hexdigest())
    for offset, (label, code, edges) in observed.items():
        print('PLT32', offset, label, 'body', code, 'edges', edges)
    bound = bind(report, observed, pins, archived_sha)

    def reject(label, trial, objects):
        try:
            bind(trial, objects, pins, archived_sha)
        except AssertionError:
            print('rejected', label)
        else:
            raise AssertionError(label)

    offset = min(pins)
    name, code, edges = observed[offset]
    reject('helper body drift', report, {**observed, offset: (name, '0' * 64, edges)})
    reject('helper edge drift', report, {**observed, offset: (name, code, '0' * 64)})
    trial = deepcopy(report)
    if 'relocations' in trial:
        trial['comparison']['relocation_qualified'] = True
    else:
        trial['mode'] = 'offset-aligned'
    reject('false match', trial, observed)
    trial = deepcopy(report)
    repeated = 240 if 'relocations' in trial else 999
    alias, code, edges = observed[repeated]
    if 'relocations' in trial:
        changed = alias[:-2] + ('1' if alias[-2] == '0' else '0') + 'E'
        next(row for row in trial['relocations'] if row['offset'] == repeated)['symbol'] = changed
    else:
        changed = alias.rsplit('.', 1)[0] + ('.2' if alias.endswith('.1') else '.1')
        next(row for row in trial['source_rela'] if row[0] == repeated)[3] = changed
    reject('split helper alias', trial, {**observed, repeated: (changed, code, edges)})
    return bound
