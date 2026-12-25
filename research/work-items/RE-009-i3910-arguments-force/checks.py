"""Corrupt private read views after authenticating the intact artifact."""
from collections import Counter
from copy import copy

from machine import BASE, INIT, MUT, ONCE, SLOT, STATE, VTABLE, after, check, code, lsda
import protocol
import release
import sites
import transition


def damage(img, addr, value):
    view = copy(img)
    check(value != img.read(addr, 1)[0], 'no corruption')

    def read(p, size):
        raw = img.read(p, size)
        if p <= addr < p + size:
            off = addr - p
            return raw[:off] + bytes([value]) + raw[off + 1:]
        return raw

    view.read = read
    return view


def changed(img, addr):
    return damage(img, addr, img.read(addr, 1)[0] ^ 1)


def reject(img, scope, calls):
    totals = Counter()

    def attempt(group, check_fn, *args):
        try:
            check_fn(*args)
        except (ValueError, KeyError):
            totals[group] += 1
            return
        raise ValueError('unexpected acceptance ' + group + ' ' + str(totals[group]))

    for start, refs in scope.items():
        for _, field, _ in refs.values():
            attempt('operand', sites.one, changed(img, start + field), start, refs)
        fn = code(img, start)
        for row in calls:
            if int(row['start'], 16) != start:
                continue
            lo, hi = int(row['slow'], 16), int(row['call'], 16)
            flag, = [i for p, i in fn.items() if lo <= p < hi and i.op_str == 'esi, 1']
            attempt('force', sites.one, damage(img, after(flag) - 4, 0), start, refs)
            if row['carried'] != '-':
                origin = int(row['carried'].split('@')[1], 16)
                attempt('capture', sites.one, changed(img, after(fn[origin]) - 1), start, refs)
    for start, pc in [(0x1535fd0, 0x1536216), (0x38b3830, 0x38b397f), (0x3d4c7c0, 0x3d4c83f),
                      (0x1535fd0, 0x15364f0), (0x3d4c7c0, 0x3d4c886)]:
        attempt('control-flow', sites.one, changed(img, after(code(img, start)[pc]) - 1), start, scope[start])
    for slot in (SLOT, BASE, VTABLE + 24, VTABLE + 32, 0x64dffd0):
        view = copy(img)
        view.dynamic = img.dynamic.copy()
        k, old, name = view.dynamic[slot]
        view.dynamic[slot] = (k, old + 16, name)
        attempt('dynamic', transition.binding, view)
    view = copy(img)
    view.dynamic = img.dynamic.copy()
    view.dynamic[0x64e0918] = (8, BASE, '')
    attempt('other-object', sites.separate, view, scope, calls)
    attempt('initial', transition.binding, changed(img, STATE))
    once = code(img, ONCE)
    attempt('dispatch', transition.once, damage(img, after(once[0x5c87e44]) - 1, 24))
    for fn, check_fn, sites_to_damage in [
        (ONCE, transition.once, [0x5c87d9f, 0x5c87da4, 0x5c87d90, 0x5c87e28, 0x5c87e2e,
                                 0x5c87e4c, 0x5c87f3f, 0x5c87f46]),
        (MUT, transition.closure, [0x155fd8b, 0x155fd97, 0x155fda9, 0x155fdb2]),
        (INIT, transition.result, [0x1568df1, 0x15692ca, 0x1569603, 0x1569611, 0x1569615]),
        (0x1696780, release.target_paths, [0x1696817, 0x1696828, 0x169683b])]:
        instructions = code(img, fn)
        for pc in sites_to_damage:
            attempt('transition', check_fn, changed(img, after(instructions[pc]) - 1))
    attempt('exception', transition.once, changed(img, lsda(img, ONCE)[0] + 12))
    for fault in ('retry', 'early'):
        attempt('model', protocol.explore, img, fault)
    print('PASS rejected', sum(totals.values()), 'controls', dict(totals))
