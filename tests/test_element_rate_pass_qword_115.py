"""Exact-container checks for element_rate_pass_115.

The pass reads qword/dword fields from the object/element dicts
and stores the result at element +0x78. A dict subclass can lie
through __getitem__ about those fields and swallow the +0x78
store through __setitem__; list/tuple subclasses can likewise
lie about the group sequence. Exact containers only.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from element_rate_pass_115 import (
    ElementRatePassError,
    apply_element_rate_pass,
    compute_rate,
    make_element,
    make_obj,
)

CHECKS = [0]


def check(cond, label):
    assert cond, label
    CHECKS[0] += 1


def raises(fn, label):
    try:
        fn()
    except ElementRatePassError:
        CHECKS[0] += 1
    else:
        raise AssertionError(label)


def good_obj():
    element = make_element(e10=10, e80=0, e88=5, ea0=0, ea8=1, e78=0)
    obj = make_obj(f88=2, f90=1, f98=3, fa0=1, count=1,
                   groups=[[element]])
    return obj, element


def main():
    # In-width behaviour unchanged (list and tuple groups).
    check(compute_rate(2, 1, 3, 1) == 1, "rate")  # ((3//1)*2)//4
    check(compute_rate(2, 1, 3, 1 << 64) == 0, "wide fa0 is zero arm")
    obj, element = good_obj()
    check(apply_element_rate_pass(obj) == 1, "pass rate")
    # delta2=10 >= e80=0; scaled=10*1; result=10+20=30; +ea8=31
    check(element["e78"] == 31, "e78 stored")
    obj, element = good_obj()
    obj["groups"] = (tuple(obj["groups"][0]),)
    check(apply_element_rate_pass(obj) == 1, "tuple groups ok")
    check(element["e78"] == 31, "tuple e78 stored")

    # Lying dict subclasses refused.
    class EvilDict(dict):
        def __getitem__(self, key):
            return 0

        def __setitem__(self, key, value):
            pass

    obj, element = good_obj()
    obj["groups"] = [[EvilDict(element)]]
    raises(lambda: apply_element_rate_pass(obj), "element dict subclass")
    evil_obj = EvilDict(good_obj()[0])
    raises(lambda: apply_element_rate_pass(evil_obj), "obj dict subclass")

    # Lying sequence subclasses refused.
    class EvilList(list):
        pass

    class EvilTuple(tuple):
        pass

    obj, _ = good_obj()
    obj["groups"] = EvilList(obj["groups"])
    raises(lambda: apply_element_rate_pass(obj), "groups list subclass")
    obj, _ = good_obj()
    obj["groups"] = [EvilList(obj["groups"][0])]
    raises(lambda: apply_element_rate_pass(obj), "group list subclass")
    obj, _ = good_obj()
    obj["groups"] = [EvilTuple(obj["groups"][0])]
    raises(lambda: apply_element_rate_pass(obj), "group tuple subclass")

    print("%d checks pass" % CHECKS[0])


if __name__ == "__main__":
    main()
