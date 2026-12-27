"""RE-002 #11364 / #3928: staking inventory unwind verdicts, rechecked without a compiler."""
import csv
import hashlib
import importlib.util
import io
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-i11364-staking-unwind-115'
SPEC = importlib.util.spec_from_file_location('staking_unwind_run', PACKET / 'run.py')
run = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(run)


class StakingUnwind(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11364-staking-unwind-115/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'capture/builds.json', 'capture/byte_sequences.sh', 'capture/capture.py', 'capture/libc_191.sh', 'capture/sitecustomize.py', 'capture/variant_b21.py', 'offline.log', 'results.tsv', 'run.py', 'summary.json'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split(maxsplit=1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_check(self):
        out = io.StringIO()
        with redirect_stdout(out):
            run.check()
        self.assertIn('check ok 734 rows', out.getvalue())

    def test_changed_compiled_record_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name in ('results.tsv', 'summary.json'):
                shutil.copy(PACKET / name, Path(tmp) / name)
            with open(Path(tmp) / 'results.tsv', newline='') as f:
                rows = list(csv.reader(f, delimiter='\t'))
            i = next(i for i, r in enumerate(rows) if r[3] == 'this-packet' and r[4] == 'equal')
            rows[i][7] = '0' * 16
            with open(Path(tmp) / 'results.tsv', 'w', newline='') as f:
                csv.writer(f, delimiter='\t', lineterminator='\n').writerows(rows)
            here, run.HERE = run.HERE, Path(tmp)
            try:
                with self.assertRaises(AssertionError):
                    run.check()
            finally:
                run.HERE = here


if __name__ == '__main__':
    unittest.main()
