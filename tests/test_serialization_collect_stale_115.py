"""Shell-packet capture must take only this run's objects, without name collisions.

run_shell copied every work/**/*.o with mtime >= start-1 into
dump/<parent>-<name>: an object the previous packet wrote in its last
second was attributed to this packet, and work/a/deps/x.o overwrote
work/b/deps/x.o (both deps-x.o), silently losing one object.
"""
import importlib.util
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-005-node115-serialization-unwind-records"


def load():
    spec = importlib.util.spec_from_file_location("ser_collect", PACKET / "collect.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class ShellCaptureTest(unittest.TestCase):
    def test_stale_excluded_and_no_collision(self):
        mod = load()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            stale = root / "work/old/deps/y.o"
            stale.parent.mkdir(parents=True)
            stale.write_bytes(b"stale-object")  # mtime = now, inside start-1
            script = root / "build.sh"
            script.write_text(
                "mkdir -p work/a/deps work/b/deps\n"
                "printf object-a > work/a/deps/x.o\n"
                "printf object-b > work/b/deps/x.o\n")
            dump = root / "dump"; dump.mkdir()
            mod.ROOT = root
            mod.run_shell(script, dump)
            got = sorted(p.read_bytes() for p in sorted(dump.glob("*.o")))
            self.assertEqual(got, [b"object-a", b"object-b"])


if __name__ == "__main__":
    unittest.main()
