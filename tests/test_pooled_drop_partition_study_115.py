import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
P = ROOT / "research/work-items/RE-002-i11388-pooled-drop-partition-study"


class PooledDropPartitionStudy(unittest.TestCase):
    def test_self_test(self):
        out = subprocess.run([sys.executable, str(P / "compare.py"), "--self-test"], capture_output=True, text=True,
                             check=True).stdout
        self.assertIn("362 target instructions", out)

    def test_log_records_each_config_once(self):
        log = (P / "offline.log").read_text()
        self.assertIn("a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", log)
        heads = re.findall(r"^== ([A-E]):", log, re.M)
        self.assertEqual(heads, list("ABCDE"))
        d = log.split("== D:")[1].split("== E:")[0]
        self.assertRegex(d, r"glue copy +1589 B .* instructions 362 \(target 362\) +equal 318 .* differing regions 35")
        self.assertNotIn("normalized-identical True", log)

    def test_no_registry_lock_committed(self):
        self.assertFalse((P / "harness/Cargo.lock").exists())


if __name__ == "__main__":
    unittest.main()
