"""Closing table of the storage component against node #115 (read as data, never executed).

  verify.py           recompute the open items; nothing may be open that open.json does not list
  verify.py --write   write open.json and table.json from the registry of today
"""
import bisect
import collections
import importlib.util
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
CHECK = HERE.parent / 'RE-009-i3910-storage-reference-check'
sys.path[:0] = [str(CHECK), str(ROOT / 'tools')]
import refs  # noqa: E402
from refs import require  # noqa: E402
import byte_progress  # noqa: E402
import capstone  # noqa: E402
import unwind_registry  # noqa: E402
from capstone import x86  # noqa: E402

spec = importlib.util.spec_from_file_location('storage_reference_check', CHECK / 'verify.py')
references = importlib.util.module_from_spec(spec)
spec.loader.exec_module(references)
OPEN, TABLE = HERE / 'open.json', HERE / 'table.json'


def number(value):
    return int(value, 16) if isinstance(value, str) else value


def data_windows():
    """(start, size) of every registered node #115 data window, sorted."""
    index = json.loads((ROOT / 'research/data-windows.json').read_text())
    rows = list(index['data_windows'])
    for shard in index['shards']:
        path = shard if isinstance(shard, str) else shard['path']
        rows += json.loads((ROOT / path).read_text()).get('data_windows', [])
    return sorted((number(w['address']), number(w['size'])) for w in rows if w.get('target') == 'node115')


def operands(target, start, size):
    """(address, target) of every direct branch and every RIP-relative operand that leaves the function."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    done = start
    for i in md.disasm(target.elf.body(start, size), start):
        done = i.address + i.size
        for o in i.operands:
            if o.type == x86.X86_OP_IMM and (i.group(x86.X86_GRP_CALL) or i.group(x86.X86_GRP_JUMP)):
                va = o.imm
            elif o.type == x86.X86_OP_MEM and o.mem.base == x86.X86_REG_RIP:
                va = done + o.mem.disp
            else:
                continue
            if not start <= va < start + size:
                yield i.address, va
    require(done == start + size, f'{start:#x}: decoded up to {done:#x}')


def survey(target):
    windows = [w for w in byte_progress.load_registry(ROOT)['windows'] if w.get('target') == 'node115']
    code = {w['start'] for w in windows}
    storage = sorted({w['start'] for w in windows if w['component'] == 'storage' and not w.get('dependency')})
    size = {a: target.elf.fdes[a]['end'] - a for a in storage}
    data = data_windows()
    starts = [d[0] for d in data]

    def covered(va):
        k = bisect.bisect_right(starts, va) - 1
        return k >= 0 and any(a <= va < a + max(n, 1) for a, n in data[max(0, k - 5):k + 1])

    count, items = collections.Counter(), collections.defaultdict(set)
    for start in storage:
        for at, va in operands(target, start, size[start]):
            section = target.section(va)
            if section == '.got':
                to = target.elf.slots.get(va)
                if not str(to).startswith('0x'):
                    count['import slot'] += 1
                    continue
                va = number(to)
                section = target.section(va)
            if section == '.plt':
                count['plt stub'] += 1
            elif section == '.text':
                count['function, registered' if va in code else 'function, open'] += 1
                if va not in code:
                    items['functions'].add(va)
            elif section in ('.rodata', '.data.rel.ro'):
                count[f'{section}, ' + ('registered' if covered(va) else 'open')] += 1
                if not covered(va):
                    items['data'].add(va)
            else:
                count['writable static' if section in ('.data', '.bss') else f'other {section}'] += 1
    unwind = unwind_registry.import_ledgers(target.elf)
    items['unwind'] = {a for a in storage if unwind.get(a, {}).get('result') != 'equal'}
    records = {number(r['start']): r for r in references.current()}
    items['no harness record'] = set(storage) - set(records)
    items['references differ'] = {a for a in storage if a in records and any(
        f['class'] not in refs.SAME + ('cell',) for f in records[a]['fields'])}
    fields = collections.Counter(f['class'] for a in storage if a in records for f in records[a]['fields'])
    table = {'functions': len(storage), 'bytes': sum(size.values()), 'operands': dict(sorted(count.items())),
             'unwind equal': len(storage) - len(items['unwind']), 'harness fields': dict(sorted(fields.items()))}
    kinds = ('functions', 'data', 'unwind', 'no harness record', 'references differ')
    return table, {k: [hex(a) for a in sorted(items[k])] for k in kinds}


def compare(recorded, found):
    """Open items that the record does not list."""
    return {k: sorted(set(found[k]) - set(recorded[k])) for k in found if set(found[k]) - set(recorded[k])}


def main(args):
    table, found = survey(refs.Target())
    if '--write' in args:
        OPEN.write_text(json.dumps(found, indent=1, sort_keys=True) + '\n')
        TABLE.write_text(json.dumps(table, indent=1, sort_keys=True) + '\n')
    recorded = json.loads(OPEN.read_text())
    new = compare(recorded, found)
    require(not new, f'open items that open.json does not list: {new}')
    for kind in ('functions', 'data', 'references differ'):  # an item missing from the record must be noticed
        if found[kind]:
            require(compare(dict(recorded, **{kind: [a for a in recorded[kind] if a != found[kind][0]]}), found),
                    f'control: {kind}')
    print(json.dumps(table, sort_keys=True))
    print('PASS open now:', {k: f'{len(v)} of {len(recorded[k])} recorded' for k, v in found.items()})


if __name__ == '__main__':
    main(sys.argv[1:])
