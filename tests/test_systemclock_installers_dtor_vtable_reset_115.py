"""Regression: the clock destructors install the wrapper vtable before
releasing the wrapped clock.

All four bodies store 0x64cdd78 + 0x10 = 0x64cdd88 at (%rdi) before the
+0x28 control block is tested and released, and install the base vtable
only afterwards:

    Emulated D2 0x6029110: 0x602912a, then 0x60291f6 / 0x6029221, 0x6029184
    wrapper  D2 0x6029230: 0x602924a, then 0x6029316 / 0x6029341, 0x60292a4
    wrapper  D0 0x6029500: 0x602951a, then 0x60295ee / 0x6029611, 0x6029572
    Emulated D0 0x6029620: 0x602963a, then 0x602970e / 0x6029731, 0x6029692
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

from systemclock_installers_115 import (
    BASE_VTABLE, EMULATED_VTABLE, WRAPPER_VTABLE, ControlBlock,
    EmulatedClock, SharedPtr, Wrapper,
)


class ObservingControl(ControlBlock):
    """Records the owner's vtable at each control-block virtual call."""

    def __init__(self, use, weak):
        super().__init__(use, weak)
        self.owner = None
        self.seen = []

    def dispose(self):
        self.seen.append(("dispose", self.owner.vtable))
        super().dispose()

    def destroy(self):
        self.seen.append(("destroy", self.owner.vtable))
        super().destroy()


def build(cls, weak):
    control = ObservingControl(1, weak)
    source = SharedPtr(object(), control)
    if cls is EmulatedClock:
        clock = cls.ctor_c1(source, 0, lambda preloaded: (0, preloaded))
        assert clock.vtable == EMULATED_VTABLE
    else:
        clock = cls.ctor_c1(source)
        assert clock.vtable == WRAPPER_VTABLE
    source.release()  # the clock now holds the last use reference
    assert (control.use, control.weak, control.seen) == (1, weak, [])
    control.owner = clock
    return clock, control


def test_wrapper_vtable_is_live_during_release():
    for cls in (Wrapper, EmulatedClock):
        for dtor in ("dtor_d2", "dtor_d0"):
            # (1, 1): inline dispose + destroy.
            clock, control = build(cls, 1)
            getattr(clock, dtor)()
            assert control.seen == [("dispose", WRAPPER_VTABLE),
                                    ("destroy", WRAPPER_VTABLE)], (
                cls.__name__, dtor, control.seen)
            assert clock.vtable == BASE_VTABLE
            # (1, 2): last use through 0x5d35070, control block survives.
            clock, control = build(cls, 2)
            getattr(clock, dtor)()
            assert control.seen == [("dispose", WRAPPER_VTABLE)], (
                cls.__name__, dtor, control.seen)
            assert clock.vtable == BASE_VTABLE


def test_vtable_store_sequence():
    # The first store precedes the null test (0x602912d), so it also
    # happens with no wrapped clock.
    class Recording(EmulatedClock):
        def __setattr__(self, name, value):
            if name == "vtable":
                self.__dict__.setdefault("stores", []).append(value)
            object.__setattr__(self, name, value)

    for wrapped in (None, SharedPtr(object(), ControlBlock(1, 1))):
        for dtor in ("dtor_d2", "dtor_d0"):
            clock = Recording(wrapped)
            clock.stores.clear()
            getattr(clock, dtor)()
            assert clock.stores == [WRAPPER_VTABLE, BASE_VTABLE], (
                dtor, clock.stores)


if __name__ == "__main__":
    test_wrapper_vtable_is_live_during_release()
    test_vtable_store_sequence()
    print("ALL CHECKS PASSED")
