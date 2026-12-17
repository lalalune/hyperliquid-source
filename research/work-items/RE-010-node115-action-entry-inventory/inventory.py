#!/usr/bin/env python3
"""List the wrapper and handler of every action in the three compiled copies of node #115's dispatch.

Static analysis only; the captured binary is read as data and never run.
Without arguments the recorded files are compared with a fresh derivation.
"""
import argparse, collections, csv, importlib.util, io, json, struct, sys
from pathlib import Path
import capstone
from capstone import x86

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
ITEMS = PACKET.parent
_spec = importlib.util.spec_from_file_location(
    'fde_ownership_115', ITEMS / 'RE-001-node115-fde-component-ownership/ownership.py')
ownership = sys.modules['fde_ownership_115'] = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ownership)

ARMS = 92
COPIES = {'central': (0x2bda7c0, 0x2bdbaa0), 'timed': (0x54a3a00, 0x55f99b0), 'recording': (0x54a2f90, 0x55faa80)}
# Handlers that all three inner routers share, so "called by every router" does not make them helpers.
COMMON_HANDLERS = {16: 0x36c8a10, 41: 0x44d7210, 63: 0x3c3f420}
FEW_CALLERS = 20


class Target:
    def __init__(self):
        self.image, fdes, rows = ownership.graph(8)
        self.end = dict(fdes)
        self.calls = {row[0]: row[1] & self.end.keys() for row in rows}
        self.callers = collections.Counter(t for found in self.calls.values() for t in found)
        self.engine = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.engine.detail = True

    def size(self, start):
        return self.end[start] - start

    def instructions(self, start):
        offset = self.image.offset(start)
        return {i.address: i for i in self.engine.disasm(self.image.data[offset:offset + self.size(start)], start)}

    def landings(self, start, code):
        """Targets of the 92-entry relative jump table that the function loads."""
        for i in code.values():
            if i.mnemonic == 'lea' and i.operands[1].mem.base == x86.X86_REG_RIP:
                table = i.address + i.size + i.operands[1].mem.disp
                if self.image.within(table, '.rodata'):
                    entries = struct.unpack_from(f'<{ARMS}i', self.image.data, self.image.offset(table))
                    found = [table + e for e in entries]
                    if all(start <= v < self.end[start] for v in found):
                        return found
        raise ValueError(f'No {ARMS}-entry table in {start:#x}')

    def target(self, i):
        operand = i.operands[0]
        if operand.type == x86.X86_OP_IMM:
            return operand.imm
        if operand.type == x86.X86_OP_MEM and operand.mem.base == x86.X86_REG_RIP:
            return self.image.relative.get(i.address + i.size + operand.mem.disp)
        return None

    def first_calls(self, router, helpers):
        """Per arm, the first function called that is not a helper of all routers.

        The walk falls through conditional branches and takes them only where the fall-through ends without a call.
        """
        code = self.instructions(router)

        def walk(pc, seen):
            branches = []
            while pc in code and pc not in seen:
                seen.add(pc)
                i = code[pc]
                pc += i.size
                if i.mnemonic == 'call':
                    callee = self.target(i)
                    if callee in self.end and callee not in helpers:
                        return callee
                elif i.mnemonic == 'ret':
                    break
                elif i.mnemonic == 'jmp':
                    pc = i.operands[0].imm if i.operands[0].type == x86.X86_OP_IMM else None
                elif i.group(x86.X86_GRP_JUMP):
                    branches.append(i.operands[0].imm)
            return next((found for found in (walk(b, seen) for b in branches) if found), None)

        return [walk(pc, set()) for pc in self.landings(router, code)]


def relation(target, wrapper, handler, helpers):
    if handler is None:
        return 'no handler'
    if handler in target.calls[wrapper]:
        return 'calls'
    both = target.calls[wrapper] & target.calls[handler] - helpers
    return 'shares callee' if any(target.callers[t] <= FEW_CALLERS for t in both) else 'open'


def build():
    target = Target()
    outer = [pair[0] for pair in COPIES.values()]
    inner = [pair[1] for pair in COPIES.values()]
    common_outer = set.intersection(*(target.calls[r] for r in outer))
    common_inner = set.intersection(*(target.calls[r] for r in inner)) - set(COMMON_HANDLERS.values())
    with open(ITEMS / 'RE-010-node115-dispatch-switches/arms.tsv') as stream:
        switches = list(csv.DictReader(stream, delimiter='\t'))
    names = {int(r['index']): r['variant'] for r in switches if r['switch'] == 'central'}
    closure = json.loads((ITEMS / 'RE-010-node115-action-dispatch-closure/records.json').read_text())
    listed = {int(r['start'], 16) for key in ('core_dispatch_fdes', 'router_handler_fdes', 'shared_admission_helper_fdes',
                                              'router_caller_fdes') for r in closure[key]}
    wrappers = {name: target.first_calls(pair[0], common_outer) for name, pair in COPIES.items()}
    handlers = {name: target.first_calls(pair[1], common_inner) for name, pair in COPIES.items()}
    for switch, found in (('central', wrappers['central']), ('direct', handlers['central']), ('timed', handlers['timed'])):
        recorded = [None if r['callee_va'] == '-' else int(r['callee_va'], 16) for r in switches if r['switch'] == switch]
        if found != recorded:
            raise ValueError(f'{switch} switch differs from RE-010-node115-dispatch-switches')
    admission = {name: set.intersection(*(target.calls[w] for w in wrappers[name])) for name in COPIES}
    runtime = set.intersection(*admission.values())

    rows, copies, everything = [], {}, runtime & listed
    for name, (router, switch) in COPIES.items():
        helpers = admission[name]
        callers = {f for f, found in target.calls.items() if router in found}
        own = set(handlers[name]) - {None}
        others = {h for n in COPIES if n != name for h in handlers[n]} - own - {None}
        relations = [relation(target, w, h, helpers) for w, h in zip(wrappers[name], handlers[name])]
        for index, (wrapper, handler, kind) in enumerate(zip(wrappers[name], handlers[name], relations)):
            rows.append([name, index, names[index], f'{wrapper:#x}', target.size(wrapper), f'{handler:#x}' if handler else '-',
                         target.size(handler) if handler else 0, kind])
        members = {router, switch} | set(wrappers[name]) | own | callers | (helpers - runtime)
        everything |= members
        copies[name] = {
            'outer_router': f'{router:#x}', 'inner_router': f'{switch:#x}',
            'outer_router_callers': sorted(map(hex, callers)),
            'admission_helpers': sorted(map(hex, helpers - runtime)),
            'distinct_wrappers': len(set(wrappers[name])), 'distinct_handlers': len(own),
            'relations': dict(sorted(collections.Counter(relations).items())),
            'wrappers_calling_another_copys_handler': sum(bool(target.calls[w] & others) for w in wrappers[name]),
            'wrappers_calling_another_actions_handler': sum(
                bool(target.calls[w] & (own - {h})) for w, h in zip(wrappers[name], handlers[name])),
            'functions': len(members), 'function_bytes': sum(map(target.size, members))}
    missing = everything - listed
    records = {
        'schema_version': 1, 'issue': 3929, 'component': 'action-dispatch', 'target_sha256': ownership.SHA,
        'copies': copies,
        'admission_helpers_of_all_copies': sorted(map(hex, runtime & listed)),
        'all_copies': {'functions': len(everything), 'bytes': sum(map(target.size, everything))},
        'not_in_recorded_closure': {'functions': len(missing), 'bytes': sum(map(target.size, missing))},
        'recorded_closure_only': sorted(map(hex, listed - everything))}
    table = io.StringIO()
    writer = csv.writer(table, delimiter='\t', lineterminator='\n')
    writer.writerow(['copy', 'index', 'variant', 'wrapper_va', 'wrapper_bytes', 'handler_va', 'handler_bytes', 'relation'])
    writer.writerows(rows)
    return target, everything, missing, records, table.getvalue()


def check(records, table, live, live_table):
    if records != live:
        raise ValueError('records.json differs from the target')
    if table != live_table:
        raise ValueError('entries.tsv differs from the target')
    for name, copy in records['copies'].items():
        if copy['distinct_wrappers'] != ARMS:
            raise ValueError(f'{name}: two actions share a wrapper')
        if copy['wrappers_calling_another_copys_handler'] or copy['wrappers_calling_another_actions_handler']:
            raise ValueError(f'{name}: a wrapper calls the handler of another action or copy')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--registry', action='store_true', help='also count registered windows among the functions')
    args = parser.parse_args()
    target, everything, missing, live, live_table = build()
    if args.write:
        (PACKET / 'records.json').write_text(json.dumps(live, indent=1) + '\n')
        (PACKET / 'entries.tsv').write_text(live_table)
    check(json.loads((PACKET / 'records.json').read_text()), (PACKET / 'entries.tsv').read_text(), live, live_table)
    print(json.dumps({k: live[k] for k in ('all_copies', 'not_in_recorded_closure', 'recorded_closure_only')}))
    if args.registry:
        windows = {w['start']: w for w in ownership.load_registry(ROOT)['windows']
                   if w.get('comparison_mode') != 'extent-mismatch' and target.end.get(w['start']) == w['end']}
        for label, group in (('all', everything), ('not in closure', missing)):
            found = [f for f in group if f in windows]
            print(label, len(found), 'of', len(group), 'registered,', sum(map(target.size, found)), 'bytes;',
                  dict(collections.Counter(windows[f]['component'] for f in found)))
    print('Verified against node #115.')


if __name__ == '__main__':
    main()
