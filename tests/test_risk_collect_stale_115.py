"""Shell-packet capture must take only this run's objects, without name collisions.

The work/ branch copied every .o with mtime >= start-1 to
dump/<parent>-<name> (previous packet's last-second objects included;
work/a/deps/x.o overwrote work/b/deps/x.o). The OUT branch flattened
relative paths with '-', so a-b/c.o overwrote a/b-c.o.
"""
import importlib.util
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-007-i3916-risk-unwind-records"
ELF = b"\x7fELF" + bytes(12) + b"\x01\x00\x3e\x00"


def load():
    spec = importlib.util.spec_from_file_location("risk_collect", PACKET / "collect.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class ShellCaptureTest(unittest.TestCase):
    def test_work_branch_stale_excluded_and_no_collision(self):
        mod = load()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            stale = root / "work/old/deps/y.o"
            stale.parent.mkdir(parents=True)
            stale.write_bytes(b"stale-object")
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

    def test_out_branch_no_flatten_collision(self):
        mod = load()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            script = root / "build.sh"
            script.write_text(
                "mkdir -p \"$1/a-b\" \"$1/a\"\n"
                "printf '\\177ELF\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\001\\000\\076\\000one' > \"$1/a-b/c.o\"\n"
                "printf '\\177ELF\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\001\\000\\076\\000two' > \"$1/a/b-c.o\"\n")
            dump = root / "dump"; dump.mkdir()
            mod.ROOT = root
            mod.run_shell(script, dump, args=["OUT"])
            got = sorted(p.read_bytes()[-3:] for p in sorted(dump.glob("*.o")))
            self.assertEqual(got, [b"one", b"two"])


if __name__ == "__main__":
    unittest.main()
