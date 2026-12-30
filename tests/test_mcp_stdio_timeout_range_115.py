"""receive() timeouts past float/platform range (#115 REA transport)."""
import io
import os
import sys
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from mcp_stdio import JsonLineReader


class TimeoutRangeTests(unittest.TestCase):
    def test_timeout_past_float_range_is_refused_statically(self):
        # math.isfinite(10**400) itself raises OverflowError, so the
        # guard crashed raw instead of the documented static ValueError.
        reader = JsonLineReader(io.BytesIO(b''))
        with self.assertRaises(ValueError):
            reader.receive(1, timeout=10 ** 400)

    def test_huge_finite_timeout_waits_for_the_frame(self):
        # queue.get(timeout=1e12) overflows platform time_t while no
        # frame has arrived; the wait must be chunked to the deadline.
        read_fd, write_fd = os.pipe()
        stream = os.fdopen(read_fd, 'rb')
        reader = JsonLineReader(stream)

        def send():
            import time
            time.sleep(0.2)
            os.write(write_fd, b'{"jsonrpc":"2.0","id":1,"result":"ok"}\n')
            os.close(write_fd)

        thread = threading.Thread(target=send)
        thread.start()
        try:
            self.assertEqual(reader.receive(1, timeout=1e12), 'ok')
        finally:
            thread.join(timeout=5)
            stream.close()


if __name__ == '__main__':
    unittest.main()
