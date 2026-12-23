"""Deep child-chain regression for the 0x58 tree teardown model."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from tree_teardown_58_115 import Node58, destroy


def main():
    # A 3000-level child chain is well past Python's default
    # recursion limit; the binary descends on its native stack,
    # so the model must destroy it deepest-first instead of
    # raising RecursionError. The deepest node also carries a
    # nested tree, torn down before its own delete.
    depth = 3000
    head = None
    for i in range(depth):
        head = Node58(i, child=head,
                      nested=object() if i == 0 else None)
    events = destroy(head)
    want = [("nested", 0)] + [("delete", i, 0x58)
                               for i in range(depth)]
    assert events == want, events[:3]

    # A cycle at the bottom of a deep chain still refuses with
    # nothing appended.
    head = None
    for i in range(depth):
        head = Node58(i, child=head)
    bottom = head
    while bottom.child is not None:
        bottom = bottom.child
    bottom.child = head
    prior = [("prior",)]
    try:
        destroy(head, prior)
    except ValueError:
        pass
    else:
        raise AssertionError("deep cycle must raise")
    assert prior == [("prior",)]

    print("2 checks pass")


if __name__ == "__main__":
    main()
