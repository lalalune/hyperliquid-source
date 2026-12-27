"""Regression: Glue.ask memo must not let a past-budget (deep) verdict poison
a later shallow ask of the same function. Run: python3 test_glue_depth_memo.py"""
import sys, types
try:
    import capstone  # noqa: F401
except ImportError:  # body() is stubbed below; capstone is never exercised
    sys.modules['capstone'] = types.SimpleNamespace(
        Cs=object, CS_ARCH_X86=0, CS_MODE_64=0, x86=types.SimpleNamespace())
import glue

FREE = 0x635de30  # glue.FREE key: sdallocx


class B:
    end = {0x1000: 0x1010, 0x2000: 0x2010}
    types = {0x1000: [], 0x2000: []}

    def first_party(self, a):
        return []


g = glue.Glue.__new__(glue.Glue)
g.b, g.memo, g.blind = B(), {}, False
# 0x1000 is drop glue reaching free; 0x2000 calls it.
g.body = lambda a: ([FREE], 0, set()) if a == 0x1000 else ([0x1000], 0, set())

assert g.ask(0x1000, depth=glue.DEPTH + 1)[0] is False  # past the budget
assert g.is_glue(0x1000) is True, 'shallow re-ask poisoned by deep memo'
assert g.ask(0x2000)[:2] == (True, True)
print('PASS')
