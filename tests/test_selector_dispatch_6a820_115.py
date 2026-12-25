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
    test_zero_qword_smallest_and_largest_pointers_are_null()
    print("%d checks pass" % CHECKS)


def test_zero_qword_smallest_and_largest_pointers_are_null():
    SelectorDispatch = m.SelectorDispatch
    # 0x5f6a862/0x5f6a922/0x5f6a9c5/0x5f6aa38/0x5f6aaa0 test %rcx/%r13/%r8 for 0.
    entries = [((b"a" * 10, 10), (b"z" * 10, 10))]
    for null_ptr in (0, 1 << 64):
        # scan arm: smallest=null, largest=null -> 1 without calling compare
        calls = []
        d = SelectorDispatch(0, 1, entries, null_ptr, null_ptr,
                             lambda a, b: calls.append((a, b)) or 0,
                             lambda built: 0)
        assert d.run() == 1 and calls == []
        # find arm: smallest=null (index=0), largest=null -> returns flag
        d2 = SelectorDispatch(7, 1, entries, null_ptr, null_ptr,
                              lambda a, b: 0,
                              lambda built: (_ for _ in ()).throw(AssertionError("find called")))
        assert d2.run() == 7
        # scan arm: non-null smallest, null largest -> compares only smallest vs key_b
        d3 = SelectorDispatch(0, 1, entries, (b"aa", 2), null_ptr,
                              lambda a, b: 0, lambda built: 0)
        assert d3.run() == 1


if __name__ == "__main__":
    main()
