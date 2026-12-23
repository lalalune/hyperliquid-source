"""Tests for the node #115 chain resolve-and-dispatch model (0x5d52d70).

Target-grounded expectations: the no-op acquire stub, the +0x1444
counter increment, the five-step handler comparison against the
relocated global (0x5d4b320) and then against each previous handler,
the unconditional fifth-step dispatch, the exact dispatch argument
list, and the input guards. Run from the repository root:

    python3 tests/test_chain_dispatch_52d70_115.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from chain_dispatch_52d70_115 import (ACQUIRE_CALLEE, ACQUIRE_OFFSET,
                                      COUNTER_OFFSET, DISPATCH_COUNT,
                                      GLOBAL_ADDRESS, GLOBAL_VALUE,
                                      HANDLER_OFFSET, HEAD_OFFSET,
                                      LINK_OFFSET, RSI_TARGET, Node,
                                      Owner, chain_dispatch)
import chain_dispatch_52d70_115 as tool0245  # noqa: E402

CHECKS = []


def check(name, condition):
    if not condition:
        raise AssertionError("failed: %s" % name)
    CHECKS.append(name)


def chain(handlers):
    node = None
    for handler in reversed(handlers):
        node = Node(handler, node)
    return node


def run(head_node, counter=0, previous=GLOBAL_VALUE):
    owner = Owner(head_node, counter, previous)
    events = []
    result = chain_dispatch(owner, events)
    return owner, result, events



def test_native_width_exactness():
    for fn in (lambda: Node(True), lambda: Owner(None, True),
               lambda: Owner(None, 0, True)):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError("bool native field not refused")
    owner, _, _ = run(chain([0x6000000]))
    owner.counter = True
    events = []
    try:
        chain_dispatch(owner, events)
    except ValueError:
        pass
    else:
        raise AssertionError("mutated bool counter not refused")
    assert events == []
    node = chain([0x6000000])
    node.head = True
    try:
        run(node)
    except ValueError:
        pass
    else:
        raise AssertionError("mutated bool handler not refused")


def main():
    test_native_width_exactness()
    check("acquire callee", ACQUIRE_CALLEE == 0x60D5390)
    check("acquire offset", ACQUIRE_OFFSET == 0x700)
    check("head offset", HEAD_OFFSET == 0x318)
    check("counter offset", COUNTER_OFFSET == 0x1444)
    check("link offset", LINK_OFFSET == 0x48)
    check("handler offset", HANDLER_OFFSET == 0x170)
    check("global address", GLOBAL_ADDRESS == 0x64ED590)
    check("global relocated value", GLOBAL_VALUE == 0x5D4B320)
    check("rsi target", RSI_TARGET == 0x5DD6060)
    check("dispatch count arg", DISPATCH_COUNT == 2)

    # 1. Head handler differs from the relocated global at once:
    # dispatch H0 with N0, counter incremented exactly once.
    owner, result, events = run(chain([0x6000000, 0x6000000]))
    check("step0 dispatches head",
          result[0] == "dispatched" and result[1] == 0x6000000)
    check("step0 node is head", result[2] is owner.head_node)
    check("step0 counter", owner.counter == 1)
    check("step0 events start with acquire",
          events[0].startswith("acquire stub called"))
    check("step0 dispatch args",
          result[3] == (result[2], RSI_TARGET, owner, 2, 0, 0))

    # 2. Head equals the global, second differs: dispatch H1.
    owner, result, events = run(chain([GLOBAL_VALUE, 0x6001000, 0x6001000]))
    check("step1 dispatches second",
          result[1] == 0x6001000 and result[2] is owner.head_node.link)
    check("step1 counter", owner.counter == 1)
    check("step1 walk event",
          any("step 0" in e and "equals previous" in e for e in events))

    # 3. First difference at step 2: dispatch H2 with N2.
    n = chain([GLOBAL_VALUE, GLOBAL_VALUE, 0x6002000, 0x6002000])
    owner, result, _e = run(n)
    check("step2 dispatches third",
          result[1] == 0x6002000
          and result[2] is owner.head_node.link.link)

    # 4. First difference at step 3: dispatch H3 with N3.
    n = chain([GLOBAL_VALUE, GLOBAL_VALUE, GLOBAL_VALUE, 0x6003000,
               0x6003000])
    owner, result, _e = run(n)
    check("step3 dispatches fourth",
          result[1] == 0x6003000
          and result[2] is owner.head_node.link.link.link)

    # 5. No difference through step 3: step 4 dispatches H4
    # unconditionally, even when H4 equals the previous handler.
    n = chain([GLOBAL_VALUE] * 5)
    owner, result, events = run(n)
    check("step4 dispatches fifth unconditionally",
          result[1] == GLOBAL_VALUE
          and result[2] is owner.head_node.link.link.link.link)
    check("step4 event",
          any("step 4" in e and "unconditionally" in e for e in events))

    # 6. The previous value is a parameter: when the global is
    # taken to equal H0, the walk continues to H1 instead.
    n = chain([0x6004000, 0x6004001])
    owner, result, _e = run(n, previous=0x6004000)
    check("custom previous walks on",
          result[1] == 0x6004001)

    # 7. Dispatch arguments are identical on every path: node,
    # 0x5dd6060, owner, 2, 0, 0.
    for handlers in ([0x6000000], [GLOBAL_VALUE, 0x6001000],
                     [GLOBAL_VALUE] * 5):
        owner, result, _e = run(chain(handlers))
        check("args shape for %d handlers" % len(handlers),
              result[3][1] == RSI_TARGET and result[3][3] == 2
              and result[3][4] == 0 and result[3][5] == 0
              and result[3][2] is owner)

    # 7b. The +0x1444 counter is a dword: incrementing 0xffffffff
    # wraps to 0, and a counter value above the dword range is read
    # at dword width before the increment.
    owner, _result, _e = run(chain([0x6000000]), counter=0xFFFFFFFF)
    check("counter wraps at dword width", owner.counter == 0)
    owner, _result, _e = run(chain([0x6000000]),
                             counter=0x100000005)
    check("counter read at dword width", owner.counter == 6)

    # 8. Input guards: a null owner raises; a chain that ends
    # before a dispatch raises; a resolved handler of 0 raises
    # instead of dispatching to address 0.
    try:
        chain_dispatch(None, [])
        check("null owner raises", False)
    except ValueError:
        check("null owner raises", True)
    try:
        run(chain([GLOBAL_VALUE]))
        check("short chain raises", False)
    except ValueError:
        check("short chain raises", True)
    try:
        run(chain([GLOBAL_VALUE] * 4 + [0]))
        check("zero handler raises", False)
    except ValueError:
        check("zero handler raises", True)
    # The zero-handler guard covers every dispatch step, not just
    # the unconditional fifth: a 0 handler that differs from the
    # previous value at steps 0..3 would tail-jump to address 0
    # exactly as the fifth-step one would.
    for step in range(4):
        try:
            run(chain([GLOBAL_VALUE] * step + [0]))
            check("zero handler raises at step %d" % step, False)
        except ValueError:
            check("zero handler raises at step %d" % step, True)
    try:
        run(None)
        check("null head node raises", False)
    except ValueError:
        check("null head node raises", True)

    for _null in (0, 1 << 64):
        try:
            chain_dispatch(_null, [])
            check("null-qword owner raises", False)
        except ValueError:
            check("null-qword owner raises", True)
        try:
            run(_null)
            check("null-qword head node raises", False)
        except ValueError:
            check("null-qword head node raises", True)
        try:
            run(Node(GLOBAL_VALUE, _null))
            check("null-qword link raises", False)
        except ValueError:
            check("null-qword link raises", True)

    # Exact shapes: subclasses spelling fields through
    # properties or swallowing stores/appends must not dispatch.
    class LyingOwner(Owner):
        @property
        def counter(self):
            return 0

        @counter.setter
        def counter(self, value):
            pass

    events = []
    try:
        chain_dispatch(LyingOwner(chain([0x6000000])), events)
        check("lying owner refused", False)
    except ValueError:
        check("lying owner refused", True)
    check("lying owner left no events", events == [])

    class LyingNode(Node):
        def handler(self):
            return 0x6000000

    try:
        run(LyingNode(GLOBAL_VALUE))
        check("lying head node refused", False)
    except ValueError:
        check("lying head node refused", True)
    try:
        run(Node(GLOBAL_VALUE, LyingNode(GLOBAL_VALUE)))
        check("lying link node refused", False)
    except ValueError:
        check("lying link node refused", True)

    class LyingEvents(list):
        def append(self, item):
            pass

    owner = Owner(chain([0x6000000]))
    try:
        chain_dispatch(owner, LyingEvents())
        check("lying events refused", False)
    except ValueError:
        check("lying events refused", True)
    check("lying events left counter untouched", owner.counter == 0)

    # A modelled field deleted after construction refuses with
    # ValueError instead of crashing raw with AttributeError on
    # the counter/previous/head/handler/link read.
    for field in ("counter", "previous", "head_node"):
        owner = Owner(chain([0x6000000]))
        delattr(owner, field)
        try:
            chain_dispatch(owner, [])
            check("deleted owner %s refused" % field, False)
        except ValueError:
            check("deleted owner %s refused" % field, True)
    owner = Owner(chain([0x6000000]))
    del owner.head_node.head
    try:
        chain_dispatch(owner, [])
        check("deleted node head refused", False)
    except ValueError:
        check("deleted node head refused", True)
    owner = Owner(chain([GLOBAL_VALUE, 0x6000000]))
    del owner.head_node.link
    try:
        chain_dispatch(owner, [])
        check("deleted node link refused", False)
    except ValueError:
        check("deleted node link refused", True)
    owner, result, events = run(chain([0x6000000]))
    check("intact owner still dispatches",
          result[1] == 0x6000000 and owner.counter == 1)

    # A str-subclass key hash-equal to a field name is not the
    # stored field: respelled counter/previous/head_node/head/link
    # refuse instead of selecting the dispatch handler. The link
    # of a node that dispatches stays unread, respelled or not.
    class Resp(str):
        pass

    def respell(obj, name):
        obj.__dict__[Resp(name)] = obj.__dict__.pop(name)
        return obj

    for field in ("counter", "previous", "head_node"):
        owner = respell(Owner(chain([0x6000000])), field)
        try:
            chain_dispatch(owner, [])
            check("respelled owner %s refused" % field, False)
        except ValueError:
            check("respelled owner %s refused" % field, True)
    owner = Owner(chain([0x6000000]))
    respell(owner.head_node, "head")
    try:
        chain_dispatch(owner, [])
        check("respelled node head refused", False)
    except ValueError:
        check("respelled node head refused", True)
    owner = Owner(chain([GLOBAL_VALUE, 0x6000000]))
    respell(owner.head_node, "link")
    try:
        chain_dispatch(owner, [])
        check("respelled walked link refused", False)
    except ValueError:
        check("respelled walked link refused", True)
    owner = Owner(chain([0x6000000]))
    respell(owner.head_node, "link")
    result = chain_dispatch(owner, [])
    check("respelled unread link still dispatches",
          result[1] == 0x6000000 and owner.counter == 1)

    # Tampered layout/global/dispatch constants refused
    # (0245): RSI_TARGET=0 / DISPATCH_COUNT=99 dispatched
    # with rsi 0 / rcx 99; GLOBAL_VALUE=0 still compared
    # against the captured 0x5d4b320 default; MASK64=255
    # masked handler 0x6000000 to 0 and falsely refused
    # the jump; ACQUIRE_CALLEE=0 still spelled the stub
    # call at 0x60d5390 in the trace.
    _owner0245 = Owner(chain([0x6000000]))
    _names0245 = ('ACQUIRE_CALLEE', 'ACQUIRE_OFFSET',
                  'HEAD_OFFSET', 'COUNTER_OFFSET',
                  'LINK_OFFSET', 'HANDLER_OFFSET',
                  'GLOBAL_ADDRESS', 'GLOBAL_VALUE',
                  'RSI_TARGET', 'DISPATCH_COUNT',
                  'MASK64', 'MASK32')
    _saved0245 = {name: getattr(tool0245, name)
                  for name in _names0245}
    try:
        for _field0245 in _names0245:
            setattr(tool0245, _field0245, 0)
            try:
                chain_dispatch(_owner0245, [])
            except ValueError as _exc0245:
                check("tampered %s refused 0245" % _field0245,
                      "not the pinned value" in str(_exc0245))
            else:
                check("tampered %s refused 0245" % _field0245, False)
            finally:
                setattr(tool0245, _field0245, _saved0245[_field0245])
    finally:
        for _name0245, _value0245 in _saved0245.items():
            setattr(tool0245, _name0245, _value0245)
    _result0245 = chain_dispatch(Owner(chain([0x6000000])), [])
    check("intact dispatch tuple 0245",
          _result0245[1] == 0x6000000
          and _result0245[3][1] == 0x5DD6060
          and _result0245[3][3] == 2)

    print("%d checks pass" % len(CHECKS))


if __name__ == "__main__":
    main()
