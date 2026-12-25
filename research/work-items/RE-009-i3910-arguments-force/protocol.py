"""Finite abstraction of the checked force path. No machine-code interpreter."""
from collections import deque
from typing import NamedTuple

from machine import ONCE, STATE, check, code


class State(NamedTuple):
    word: int
    phase: str
    calls: int
    payload: str

    def label(self):
        return f'{self.word}/{self.phase}/{self.calls}/{self.payload}'


def explore(img, fault=None):
    """Saturate observable state changes under the selected protocol.

    The action labels refer to the guards and stores checked in transition.py.
    Waiting, failed CAS and ready observations do not write the word. We
    collapse those stutters. Aborts and scheduling are outside this model.
    """
    fn = code(img, ONCE)
    val = lambda pc: fn[pc].operands[1].imm
    mask = val(0x5c87d9f)
    queued = val(0x5c87da4)
    running = val(0x5c87d90)
    prior_poison = val(0x5c87e28)
    ready = val(0x5c87e2e)
    poison = val(0x5c87f3f)
    initial = State(int.from_bytes(img.read(STATE, 4), 'little'), 'new', 0, 'function')
    todo, seen, edges = deque([initial]), set(), []

    def successors(s):
        low = s.word & mask
        if low == ready:
            return
        if ((low - 2) & 0xffffffff) < val(0x5c87daa):
            # A successful CAS owns the callback. A failed CAS rechecks the new word.
            phase = 'reject' if low == prior_poison and fault != 'retry' else 'invoke'
            yield 'claim', 0x5c87d93, State((s.word & queued) | running, phase, s.calls, s.payload)
            return
        check(low == running, 'bad low bits')
        if not s.word & queued:
            yield 'first waiter', 0x5c87dc8, s._replace(word=s.word | queued)
        if s.phase == 'invoke':
            yield 'call initializer', 0x155fda2, s._replace(phase='computing', calls=s.calls + 1)
        if s.phase == 'computing':
            yield 'return String', 0x1569645, s._replace(phase='temporary')
        if s.phase == 'temporary':
            yield 'store length', 0x155fda9, s._replace(phase='partial', payload='length_only')
        if s.phase == 'partial':
            yield 'store capacity and pointer', 0x155fdb2, s._replace(phase='full', payload='String')
        wake = ' and wake' if s.word & queued else ''
        if s.phase == 'full' or (s.phase == 'partial' and fault == 'early'):
            yield 'publish' + wake, 0x5c87e4a, s._replace(word=ready, phase='complete')
        if s.phase in ('computing', 'reject'):
            yield 'poison' + wake, 0x5c87f44, s._replace(word=poison, phase='poisoned')

    while todo:
        s = todo.popleft()
        if s in seen:
            continue
        seen.add(s)
        check(s.calls <= 1, 'second initializer invocation')
        check(s.word != ready or (s.payload == 'String' and s.calls == 1), 'partial publication')
        check(s.word != poison or (s.payload == 'function' and s.calls == 1), 'poisoned payload')
        for action, address, dest in successors(s):
            edges.append(dict(before=s.label(), action=action, pc=hex(address), after=dest.label()))
            todo.append(dest)
    check({s.word for s in seen} == {0, 1, 2, 3, 5}, 'reachable words')
    check({s.word for s in seen if s.phase == 'reject'} == {1, 5}, 'poison re-entry')
    return seen, edges
