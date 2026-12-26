"""vote-help build.py: stale objects of an earlier build are not kept, and a build with no objects fails."""
import importlib.util
from pathlib import Path
import shutil
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-i11364-unwind-sweep-vote-help-a'


class BuildObjects(unittest.TestCase):
    def run_build(self, td, make_object):
        td = Path(td)
        packet = td / 'research/work-items/RE-002-i11364-unwind-sweep-vote-help-a'
        packet.mkdir(parents=True)
        shutil.copy(PACKET / 'build.py', packet / 'build.py')
        (packet / 'steps.tsv').write_text('start\tpacket\tbuild\n0x1000\tRE-010-node115-foo\tcase1\n')
        (td / 'research/byte-windows.json').write_text('{}')
        fake = td / 'research/work-items/RE-010-node115-foo'
        fake.mkdir(parents=True)
        (fake / 'verify.py').write_text(
            "from pathlib import Path\n"
            "def rebuild(build, target):\n"
            "    objects = Path(target) / 'RE-010-node115-foo' / build / 'objects'\n"
            "    objects.mkdir(parents=True, exist_ok=True)\n"
            + ("    (objects / 'fresh.rcgu.o').write_bytes(b'fresh')\n" if make_object else ""))
        out = td / 'out'
        case = out / 'foo/case1'
        case.mkdir(parents=True)
        (case / 'stale.rcgu.o').write_bytes(b'stale')
        spec = importlib.util.spec_from_file_location('vote_help_build_0704', packet / 'build.py')
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod, out, case

    def test_stale_objects_are_not_kept(self):
        with tempfile.TemporaryDirectory() as td:
            mod, out, case = self.run_build(td, make_object=True)
            mod.main(str(out))
            self.assertEqual(sorted(p.name for p in case.iterdir()), ['fresh.rcgu.o'])

    def test_a_build_with_no_objects_fails(self):
        with tempfile.TemporaryDirectory() as td:
            mod, out, case = self.run_build(td, make_object=False)
            with self.assertRaises(SystemExit):
                mod.main(str(out))


if __name__ == '__main__':
    unittest.main()
