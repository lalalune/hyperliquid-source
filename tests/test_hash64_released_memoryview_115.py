"""Released-memoryview refusal for the Hash64 0x61c38a0 model.

Run under plain python3:
    python3 tests/test_hash64_released_memoryview_115.py
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

from hash64_61c38a0_115 import hash64  # noqa: E402


def main():
    view = memoryview(b"abc")
    view.release()
    try:
        hash64(view)
    except TypeError as exc:
        assert str(exc) == "data must be a bytes-like buffer", exc
    else:
        raise AssertionError("released memoryview was not refused")
    # Live exact buffers still hash as before.
    assert hash64(memoryview(b"abcd")) == hash64(b"abcd")
    assert hash64(bytearray(b"abcd")) == hash64(b"abcd")
    print("hash64 released memoryview refusal PASS")


if __name__ == "__main__":
    main()
