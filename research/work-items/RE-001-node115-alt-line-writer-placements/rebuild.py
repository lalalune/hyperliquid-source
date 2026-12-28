"""Place the shared operands of the #115 record and line writers. Use --write to update the packet."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = HERE.parent
sys.path.insert(0, str(ROOT/'tools'))
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

NODE = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SOURCES = ('RE-012-node115-abci-latency-record', 'RE-012-node115-json-line-writer',
           'RE-012-node115-tuple-line-writers')
# Functions with their own matched window. The packet named here never reads a writer measured below.
IDENTITY = {
    '_rjem_malloc': (0x6355830, 'RE-002-node115-jemalloc-source-link'),
    '_rjem_sdallocx': (0x635de30, 'RE-002-node115-jemalloc-source-link'),
    '_RNvNtCslNYArtu3iFV_5alloc7raw_vec12handle_error': (0x141e264, 'RE-001-node115-reserve-growth'),
    '_RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup': (0x1680cab, 'RE-002-node115-sysroot-call-link'),
    '_ZN6chrono6offset3utc3Utc3now': (0x1629690, 'RE-002-node115-thinlto-constant-references'),
    '_ZN6chrono5naive8datetime13NaiveDateTime21signed_duration_since': (
        0x162a290, 'RE-002-node115-vendor-overflow-census'),
    '_ZN4base7records6Writer6rolled': (0x1546570, 'RE-001-node115-foundation-daily-liner'),
    '_ZN4base7records5Liner3new': (0x14c3b30, 'RE-001-i3906-foundation-core-logic-wave1'),
    '_ZN4base7records5Liner4file': (0x14c3950, 'RE-001-node115-foundation-liner'),
    '_ZN3std2io8buffered9bufwriter18BufWriter$LT$W$GT$9flush_buf': (0x1533e80, 'RE-001-node115-foundation-liner'),
    '_ZN3std2io8buffered9bufwriter18BufWriter$LT$W$GT$14write_all_cold': (
        0x1533d60, 'RE-002-node115-sysroot-imports-link'),
    '_ZN4base7metrics4Gate3due': (0x154ce40, 'RE-012-node115-utc-cadence-order'),
    '_ZN10serde_json3ser27format_escaped_str_contents': (0x50a3510, 'RE-002-node115-json-string-writers-link'),
    'base_reserve': (0x14cac50, 'RE-002-node115-sort-reverse-link'),
}
DROP_ERROR = '_ZN4core3ptr42drop_in_place$LT$std..io..error..Error$GT$'
# The append and flush bodies are inlined from base and keep the drop of its unit.
BASE_ERROR = (0x14c4d00, 'RE-002-node115-wave20-alloc-drop-link')
LINE = '_ZN4base7records5Liner4line'
DROP_LINER = '_ZN4core3ptr41drop_in_place$LT$base..records..Liner$GT$'
DROP_FILE = 'BufWriter$LT$std..fs..File$GT$$GT$$GT$'
UNWIND = '_Unwind_Resume'
# One address everywhere, read from another window only.
HELD_OUT = ('own_reserve', 'reserve21do_reserve_and_handle', '_ZN4base7metrics5FLUSH', '_ZN4itoa55_', '11collect_str')


def digest(data):
    return sha256(data).hexdigest()


def require(ok, what):
    if not ok:
        raise ValueError(what)


class Target:
    def __init__(self):
        self.data = data = (ROOT/'artifacts/node/115/hl-node').read_bytes()
        require(digest(data) == NODE, 'target')
        table = {s['name']: s for s in sections(data)}
        self.delta = table['.text']['offset']-table['.text']['address']
        self.ends = {r['start']: r['end'] for r in fde_extents(data)[1] if r['section'] == '.text'}
        self.plt = table['.plt']
        self.slots, self.names = defaultdict(list), defaultdict(list)
        got = table['.got']
        symbols, strings = table['.dynsym']['offset'], table['.dynstr']['offset']
        self.stubs = defaultdict(list)
        for rela in ('.rela.dyn', '.rela.plt'):
            self.read(data, table[rela], got, symbols, strings)

    def read(self, data, rela, got, symbols, strings):
        for at in range(rela['offset'], rela['offset']+rela['size'], 24):
            slot, info, addend = struct.unpack_from('<QQq', data, at)
            jump = info & 0xffffffff == 7
            if not jump and not got['address'] <= slot < got['address']+got['size']:
                continue
            if info & 0xffffffff == 8:
                self.slots[addend].append(slot)
            elif info >> 32:
                name = strings+struct.unpack_from('<I', data, symbols+24*(info >> 32))[0]
                (self.stubs if jump else self.names)[data[name:data.index(b'\0', name)].decode()].append(slot)

    def body(self, start):
        return self.data[start+self.delta:self.ends[start]+self.delta]

    def operand(self, start, rel):
        return start+rel['offset']+struct.unpack_from('<i', self.body(start), rel['offset'])[0]-rel['addend']

    def copies(self, compiled):
        """Starts of every function with the compiled body outside its recorded fields."""
        want = bytes.fromhex(compiled['body'])
        mask = {i for x in compiled['relocations'] for i in range(x['offset'], x['offset']+4)}
        clean = bytes(0 if i in mask else b for i, b in enumerate(want))
        out = []
        for start, end in self.ends.items():
            if end-start == len(want):
                body = self.body(start)
                if all(i in mask or a == b for i, (a, b) in enumerate(zip(body, clean))):
                    out.append(start)
        return sorted(out)

    def unwind(self):
        """The stubs that jump through the imported _Unwind_Resume slot."""
        slot, = self.stubs[UNWIND]
        found, at = [], self.data.find(b'\xff\x25', self.plt['offset'])
        while 0 <= at < self.plt['offset']+self.plt['size']:
            pc = at-self.plt['offset']+self.plt['address']
            if pc+6+struct.unpack_from('<i', self.data, at+2)[0] == slot:
                found.append(pc)
            at = self.data.find(b'\xff\x25', at+1)
        return found


def load():
    rows, shapes = [], {}
    for packet in SOURCES:
        compiled = json.loads((ITEMS/packet/'compiled.json').read_bytes())
        for name, f in compiled.items():
            shapes[packet, name] = f
        for r in json.loads((ITEMS/packet/'records.json').read_bytes())['records']:
            f = compiled[r['function']]
            rows.append(dict(packet=packet, function=r['function'], start=r['start'], end=r['end'],
                             code=bytes.fromhex(f['body']), fields=f['relocations']))
    return sorted(rows, key=lambda r: r['start']), shapes


def nearest(values, start, rank=0):
    return sorted(values, key=lambda v: abs(v-start))[rank]


def predict(rows, shapes, target, rank=0):
    """Return one frozen {offset: (rule, destination)} map per writer."""
    record, line = SOURCES[:2]
    errors = target.copies(shapes[line, 'error'])
    files = target.copies(shapes[record, 'file'])
    liners = target.copies(shapes[record, 'drop'])
    stub = target.unwind()
    append, = target.copies(shapes[line, 'line'])
    seen = defaultdict(dict)
    for r in rows:
        for x in r['fields']:
            key = next((k for k in HELD_OUT if k in x['symbol']), None)
            if key:
                seen[key].setdefault(r['start'], set()).add(target.operand(r['start'], x))
    plans = []
    for r in rows:
        plan, start = {}, r['start']
        for x in r['fields']:
            name, value, rule = x['symbol'], None, None
            held = next((k for k in HELD_OUT if k in name), None)
            if name in IDENTITY:
                value, rule = IDENTITY[name][0], 'identity'
            elif name == LINE:
                value, rule = append, 'identity'
            elif name == DROP_ERROR and r['packet'] != SOURCES[2]:
                value, rule = BASE_ERROR[0], 'identity'
            elif name in ('own_io_drop', DROP_ERROR):
                value, rule = nearest(errors, start, rank), 'nearest'
            elif name == DROP_LINER:
                value, rule = nearest(liners, start, rank), 'nearest'
            elif name.endswith(DROP_FILE):
                value, rule = nearest(files, start, rank), 'nearest'
            elif name == UNWIND:
                value, rule = (stub[0] if len(stub) == 1 else None), 'import'
            elif held:
                found = {v for s, vs in seen[held].items() if s != start for v in vs}
                value, rule = (next(iter(found)) if len(found) == 1 else None), 'held-out'
            elif x['kind'] == 9 and len(target.names[name]) == 1:
                plan[x['offset']] = ('import', target.names[name][0])
                continue
            if value is None:
                continue
            # A GOT operand needs the only slot that holds the function.
            if x['kind'] == 9 and rule != 'held-out':
                value = target.slots[value][0] if len(target.slots[value]) == 1 else None
            if value is not None:
                plan[x['offset']] = (rule, value)
        plans.append(plan)
    return plans


def link(code, start, fields, plan, shift=0):
    out = bytearray(code)
    for x in fields:
        if x['offset'] in plan:
            at = x['offset']
            require(out[at:at+4] == bytes(4) and x['kind'] in (2, 4, 9), 'open field')
            struct.pack_into('<i', out, at, plan[at][1]+shift+x['addend']-start-at)
    return bytes(out)


def run():
    target = Target()
    rows, shapes = load()
    plans, second = (predict(rows, shapes, target, rank) for rank in (0, 1))
    records, image, totals, rules = [], bytearray(), Counter(), Counter()
    for r, plan, other in zip(rows, plans, second, strict=True):
        start, fields, body = r['start'], r['fields'], target.body(r['start'])
        left = [x for x in fields if x['offset'] not in plan]
        linked = link(r['code'], start, fields, plan)
        for x in fields:
            at = x['offset']
            if at not in plan:
                continue
            require(linked[at:at+4] == body[at:at+4], f'{start:#x}+{at} {x["symbol"]}')
            moved = linked[:at]+link(r['code'], start, [x], {at: plan[at]}, 8)[at:at+4]+linked[at+4:]
            require(not compare(moved, body, left)['relocation_qualified'], 'shift accepted')
            if plan[at][0] == 'nearest':
                require(other[at][1] != target.operand(start, x), 'second copy accepted')
                totals['second_copy_rejected'] += 1
        result = compare(linked, body, left)
        require(result['relocation_qualified'], f'{start:#x}')
        totals.update(windows=1, bytes=len(body), raw_before=compare(r['code'], body, fields)['raw_equal_bytes'],
                      raw_after=result['raw_equal_bytes'], raw_equal=result['raw_equal'],
                      placed=len(plan), open=len(left))
        rules.update(k for k, _ in plan.values())
        records.append(dict(start=start, end=r['end'], packet=r['packet'], function=r['function'],
                            source_offset=len(image), source_body_sha256=digest(linked),
                            prior_body_sha256=digest(r['code']), target_body_sha256=digest(body),
                            placements=[dict(offset=o, rule=k, destination=v) for o, (k, v) in sorted(plan.items())],
                            relocations=[{k: x[k] for k in ('offset', 'kind', 'addend', 'symbol')} for x in left]))
        image += linked
    return dict(target_sha256=NODE, totals=dict(totals), rules=dict(sorted(rules.items())),
                records=records), bytes(image)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    report, code = run()
    text = json.dumps(report, indent=1)+'\n'
    if args.write:
        (HERE/'records.json').write_text(text, encoding="utf-8")
        (HERE/'linked-code.bin').write_bytes(code)
    else:
        require((HERE/'records.json').read_text(encoding="utf-8") == text and (HERE/'linked-code.bin').read_bytes() == code, 'packet')
    print(report['totals'], report['rules'])
