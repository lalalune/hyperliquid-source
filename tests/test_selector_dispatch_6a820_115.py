"""Exact-int regression tests for tools/selector_dispatch_6a820_115.py (#115)."""
import importlib.util
import os
import sys

_PATH = os.path.join(os.path.dirname(__file__), "..", "tools",
                     "selector_dispatch_6a820_115.py")
_spec = importlib.util.spec_from_file_location("selector_dispatch_6a820_115", _PATH)
m = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(m)

CHECKS = 0


class EvilAnd(int):
    def __and__(self, other):
        return 1


class EvilSign(int):
    def __and__(self, other):
        return 0x80000000


def raises(fn):
    global CHECKS
    CHECKS += 1
    try:
        fn()
    except ValueError:
        return
    raise AssertionError("expected ValueError")


def eq(got, want):
    global CHECKS
    CHECKS += 1
    assert got == want, (got, want)


def dispatch(**kw):
    args = dict(flag=0, count=1, entries=[((b"a", 9), (b"b", 9))],
                smallest=(b"a", 1), largest=None,
                compare=lambda a, b: 1, find=lambda built: 0)
    args.update(kw)
    return m.SelectorDispatch(**args)


def main():
    # Int subclasses must not decide masked width/sign via __and__.
    raises(lambda: m._exact(EvilAnd(0), "flag", m.MASK32))
    raises(lambda: m.user_slice((b"x", EvilAnd(8))))
    raises(lambda: m._slice((b"x", EvilAnd(0))))
    raises(lambda: dispatch(flag=EvilAnd(0)).run())
    raises(lambda: dispatch(count=EvilAnd(1)).run())
    raises(lambda: dispatch(compare=lambda a, b: EvilSign(1)).run())
    raises(lambda: dispatch(flag=1,
                            find=lambda built: EvilAnd(0)).run())
    # bool/float/str still rejected everywhere exact ints are required.
    raises(lambda: dispatch(flag=True).run())
    raises(lambda: dispatch(count=1.0).run())
    raises(lambda: m._slice((b"x", "1")))
    # Unchanged exact behaviour, including wide spellings wrapping.
    eq(m._exact((1 << 32) + 5, "flag", m.MASK32), 5)
    eq(m._exact(-1, "compare result", m.MASK32), m.MASK32)
    eq(m.user_slice((b"x", 8)), (b"x", 0))
    eq(m.user_slice((b"x", (1 << 64) + 8)), (b"x", 0))
    eq(m._slice((b"x", (1 << 64) + 1)), (b"x", 1))
    eq(dispatch().run(), 0)                      # compare +1: no overlap
    eq(dispatch(compare=lambda a, b: -1).run(), 1)
    eq(dispatch(flag=0x100, count=0).run(), 0)   # flag low byte 0, count 0
    eq(dispatch(flag=1, smallest=None, largest=None).run(), 1)
    # Exact shapes: a lying entries/entry/key/slice spelling or a
    # non-callable oracle must refuse, not spell the overlap answer
    # or crash raw with TypeError.
    class LyingList(list):
        def __getitem__(self, index):
            return ((b"z", 9), (b"z", 9))

    raises(lambda: dispatch(entries=LyingList(
        [((b"a", 9), (b"b", 9))])).run())
    raises(lambda: dispatch(entries=(((b"a", 9), (b"b", 9)),)).run())
    raises(lambda: dispatch(entries=[[(b"a", 9), (b"b", 9)]]).run())
    raises(lambda: dispatch(entries=[((bytearray(b"a"), 9),
                                      (b"b", 9))],
                            largest=(b"a", 1),
                            compare=lambda a, b: -1).run())
    raises(lambda: dispatch(smallest=[b"a", 1]).run())
    raises(lambda: dispatch(smallest=("a", 1)).run())
    raises(lambda: dispatch(compare=42).run())
    raises(lambda: dispatch(flag=1, find=42).run())
    # Oracles stay unread on the arms that never call them.
    eq(dispatch(count=0, compare=42, entries="junk").run(), 0)
    eq(dispatch(find=42).run(), 0)
    # Oracle mutation: the compare/find oracles run caller code
    # mid-dispatch. A count mutated to a str/None/int subclass
    # must refuse with ValueError at the bound re-read, not crash
    # raw with TypeError or spell the bound; a flag mutated by
    # the find oracle must not be returned verbatim.
    def mutating_count(value, result=1, **kw):
        d = dispatch(count=2, entries=[((b"a", 9), (b"b", 9))] * 2,
                     **kw)
        def compare(a, b):
            d.count = value
            return result
        d.compare = compare
        return d
    raises(lambda: mutating_count("evil").run())
    raises(lambda: mutating_count(None).run())
    raises(lambda: mutating_count(EvilAnd(2)).run())
    raises(lambda: mutating_count("evil", result=-1, smallest=None,
                                  largest=(b"a", 1)).run())
    # A count mutated to a genuine smaller qword ends the scan.
    eq(mutating_count(1).run(), 0)
    def mutating_flag(value):
        d = dispatch(flag=1, smallest=(b"a", 1), largest=None)
        def find(built):
            d.flag = value
            return 0
        d.find = find
        return d
    raises(lambda: mutating_flag("evil-flag").run())
    raises(lambda: mutating_flag(EvilAnd(1)).run())
    eq(mutating_flag((1 << 32) + 7).run(), 7)
    # Find-arm oracle mutation: the find oracle runs before the
    # index >= count bound check, so a count it mutates must
    # refuse at that re-read, not crash raw or spell the bound;
    # a genuine smaller qword ends the arm with 0.
    def find_mutating_count(value):
        d = dispatch(flag=1, count=1, smallest=(b"a", 1),
                     largest=None)
        def find(built):
            d.count = value
            return 0
        d.find = find
        return d
    raises(lambda: find_mutating_count("evil").run())
    raises(lambda: find_mutating_count(None).run())
    raises(lambda: find_mutating_count(EvilAnd(1)).run())
    eq(find_mutating_count(0).run(), 0)
    eq(find_mutating_count((1 << 64) + 1).run(), 1)
    # Non-None-largest find arm: the compare oracle runs before
    # the return, so a flag it mutates must refuse at the
    # re-read; a genuine wide flag wraps and the overlap answer
    # is unchanged.
    def compare_mutating_flag(value, result=1):
        d = dispatch(flag=1, count=1, smallest=(b"a", 1),
                     largest=(b"a", 1))
        def compare(a, b):
            d.flag = value
            return result
        d.compare = compare
        return d
    raises(lambda: compare_mutating_flag("evil-flag").run())
    raises(lambda: compare_mutating_flag(None).run())
    raises(lambda: compare_mutating_flag(EvilAnd(1)).run())
    eq(compare_mutating_flag((1 << 32) + 7).run(), 1)
    eq(compare_mutating_flag((1 << 32) + 7, result=-1).run(), 0)
    print("%d checks pass" % CHECKS)


if __name__ == "__main__":
    main()
