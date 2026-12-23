"""Negative controls on private interpreter instances, never on the captured ELF."""
from replay_lifecycle import HERE, USERS, World, cases, r, require, run, x

JUMPS = [
    ('compatible_0', 0x58F9C6E, 'owner'),
    ('compatible_0', 0x58F9C95, 'reduce_only'),
    ('compatible_1', 0x58F9EFB, 'side'),
    ('owner_0', 0x58F1D8A, 'missing owner'),
    ('owner_1', 0x590463B, 'affected users'),
    ('both_lists_0', 0x5903A47, 'status rows'),
    ('both_lists_1', 0x5903B50, 'cancellation rows'),
    ('both_lists_0', 0x5903B12, 'margin tag'),
    ('limits_0', 0x59120D6, 'maker cap'),
    ('limits_1', 0x59121B3, 'taker cap'),
    ('stale_0', 0x5911F83, 'zero position'),
    ('stale_1', 0x5911FE0, 'clamp'),
    ('reserve_0', 0x5903D91, 'reserve result'),
    ('reserve_1', 0x5904282, 'optional cleanup'),
    ('reserve_1', 0x59042F6, 'prior fills'),
    ('reduce_0', 0x5904B78, 'reduction direction'),
]


def invert(image, pc):
    at = image.offset(pc)
    first, second = image.blob[at:at+2]
    if 0x70 <= first <= 0x7f:
        return {pc: first ^ 1}
    require(first == 15 and 0x80 <= second <= 0x8f, f'expected Jcc at {pc:#x}')
    return {pc+1: second ^ 1}


class BranchControl(World):
    """Apply the flip on the intended operation, after the original setup."""

    def run_op(self, op):
        self.before_index += 1
        if self.before_index != self.index+1:
            return super().run_op(op)
        self.patches.update(invert(self.image, self.pc))
        self.cache.pop(self.pc, None)
        self.seen.discard(self.pc)
        try:
            return super().run_op(op)
        finally:
            self.hit = self.pc in self.seen
            self.patches.clear()
            self.cache.pop(self.pc, None)


class EventControl(World):
    def events(self, ev, fills=(), fills_raw=()):
        ptr, n = self.q(ev+8), self.q(ev+16)
        if n and self.q(ptr+(n-1)*0x2b8) == 10:
            a = ptr+(n-1)*0x2b8+8
            if self.q(a+24) == 3:
                self.fired = True
                if self.edit == 'legacy':
                    return r.World.events(self, ev, fills, fills_raw)
                o1, o2, o3 = self.ring_rows(a, 0x30)
                if self.edit == 'missing key':
                    self.words(a+24, 2)
                elif self.edit == 'wrong order':
                    self.words(self.q(o1+0x20), 999)
                elif self.edit == 'vector length':
                    self.words(o3+0x28, 128)
                elif self.edit == 'key order':
                    self.memory.put_bytes(o2, self.b(o1, 20))
        return super().events(ev, fills, fills_raw)


def main():
    image = x.load_image()
    all_ops = dict(cases())
    saved = (HERE / 'book.tsv').read_text()
    full = (HERE / 'exchange.tsv').read_text()
    for name, pc, label in JUMPS:
        w = BranchControl(image)
        w.pc, w.before_index, w.hit = pc, 0, False
        w.index = {
            0x58F9C6E: 6, 0x58F9C95: 3, 0x58F9EFB: 2, 0x58F1D8A: 3,
            0x5911F83: 9, 0x5911FE0: 9,
            0x5903A47: 7, 0x5903B50: 7, 0x5903B12: 7,
            0x5903D91: 1, 0x5904282: 1, 0x59042F6: 1,
            0x59120D6: 5, 0x59121B3: 5, 0x590463B: 2, 0x5904B78: 3,
        }.get(pc, 0)
        try:
            _, observed, exchange, _ = run(image, name, all_ops[name], world=w)
        except RuntimeError as e:
            require(isinstance(e.__cause__, (AssertionError, x.Halt)), 'unexpected error '+str(e))
            result = f'stopped {type(e.__cause__).__name__} {e}'
        else:
            affected = [kind for kind, seq, text in [('Book', observed, saved), ('Exchange', exchange, full)]
                        if '\n'.join(seq)+'\n' not in text]
            require(bool(affected) == (pc != 0x5904282), f'unexpected mutation result {pc:#x}')
            result = 'differed ' + ' '.join(affected) if affected else 'unchanged (negative)'
        require(w.hit, f'unreached mutation {pc:#x}')
        print(name, w.index, hex(pc), label, result, flush=True)
    for edit, wanted in [('legacy', 'tag 10 head'), ('missing key', 'tag 10 repeats engine removal map'),
                         ('wrong order', 'tag 10 repeats engine removal map'),
                         ('vector length', 'OID vec bounds'), ('key order', 'map keys')]:
        w = EventControl(image)
        w.edit, w.fired = edit, False
        w.build([r.USERS[c] for c in USERS])
        try:
            for op in all_ops['both_lists_0']:
                w.run_op(op)
        except AssertionError as exc:
            require(w.fired and str(exc) == wanted, 'wrong failure: ' + str(exc))
            print('event', edit, 'detected', exc)
        else:
            raise AssertionError('undetected event control ' + edit)


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Python assertions must be enabled')
    main()
