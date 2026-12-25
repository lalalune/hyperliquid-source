"""Released-memoryview refusal for the seedless hash-long model.

Run under plain python3:
    python3 tests/test_hash_seedless_released_memoryview_115.py
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

from hash_seedless_61c2890_115 import hash_seedless  # noqa: E402


def main():
    view = memoryview(bytes(241))
    view.release()
    try:
        hash_seedless(view)
    except ValueError as exc:
        assert str(exc) == "data must be a bytes-like buffer", exc
    else:
        raise AssertionError("released memoryview was not refused")
    data = bytes(range(241))
    assert hash_seedless(memoryview(data)) == hash_seedless(data)
    print("hash_seedless released memoryview refusal PASS")


if __name__ == "__main__":
    main()
