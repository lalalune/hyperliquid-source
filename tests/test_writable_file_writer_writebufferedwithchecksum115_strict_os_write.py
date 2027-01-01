import ast, os, tempfile, unittest
from pathlib import Path
TOOL = Path(__file__).resolve().parents[1] / 'tools/writable_file_writer_writebufferedwithchecksum115.py'

def load_helper():
    src = TOOL.read_text(encoding="utf-8")
    tree = ast.parse(src)
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "_strict_os_write":
            ns = {}
            exec(ast.get_source_segment(src, node), ns)
            return ns["_strict_os_write"]
    raise AssertionError("helper missing")

class StrictOsWriteTest(unittest.TestCase):
    def test_no_bare_os_write_outside_helper(self):
        src = TOOL.read_text(encoding="utf-8")
        tree = ast.parse(src)
        bad = []
        for node in tree.body:
            if isinstance(node, ast.FunctionDef) and node.name == "_strict_os_write":
                continue
            for n in ast.walk(node):
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) \
                        and n.func.attr in ("write", "pwrite") \
                        and isinstance(n.func.value, ast.Name) and n.func.value.id == "os":
                    bad.append(n.lineno)
        self.assertEqual(bad, [])

    def test_partial_write_loops_until_complete(self):
        write_all = load_helper()
        chunks = []
        real_write = os.write
        def partial(fd, data):
            take = min(3, len(data))
            chunks.append(bytes(data[:take]))
            return take
        os.write = partial
        try:
            self.assertEqual(write_all(999, b"abcdefghij"), 10)
        finally:
            os.write = real_write
        self.assertEqual(b"".join(chunks), b"abcdefghij")

    def test_partial_pwrite_advances_offset(self):
        write_all = load_helper()
        seen = []
        real_pwrite = os.pwrite
        def partial(fd, data, offset):
            take = min(2, len(data))
            seen.append((offset, bytes(data[:take])))
            return take
        os.pwrite = partial
        try:
            self.assertEqual(write_all(999, b"abcdef", 100), 6)
        finally:
            os.pwrite = real_pwrite
        self.assertEqual(seen, [(100, b"ab"), (102, b"cd"), (104, b"ef")])

    def test_zero_progress_raises(self):
        write_all = load_helper()
        real_write = os.write
        os.write = lambda fd, data: 0
        try:
            with self.assertRaises(OSError):
                write_all(999, b"data")
        finally:
            os.write = real_write

    def test_real_fd_unchanged(self):
        write_all = load_helper()
        fd, path = tempfile.mkstemp()
        try:
            self.assertEqual(write_all(fd, b"hello wal"), 9)
            self.assertEqual(write_all(fd, b"tail", 5), 4)
            os.lseek(fd, 0, os.SEEK_SET)
            self.assertEqual(os.read(fd, 64), b"hellotail")
            self.assertEqual(write_all(fd, b""), 0)
        finally:
            os.close(fd)
            os.unlink(path)

if __name__ == "__main__":
    unittest.main()
