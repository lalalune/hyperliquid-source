"""Auto-discovered Ghidra installs are selected by numeric version.

Lexicographic name ordering prefers ghidra_9.2.4_PUBLIC over
ghidra_12.1.4_PUBLIC (and 11.9 over 11.10), so doctor/REA discovery would
silently use the older installation when several are present.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

DOCTOR = Path(__file__).resolve().parents[1] / 'tools/doctor.py'


class DoctorGhidraVersionOrderTests(unittest.TestCase):
    def installation(self, root, name):
        directory = root / '.local/share/rea-tools' / name
        (directory / 'support').mkdir(parents=True)
        (directory / 'Ghidra').mkdir()
        # Discovery-only fixture: this is not a Ghidra installation or launcher.
        (directory / 'support/analyzeHeadless').write_text('fixture; never execute\n')
        (directory / 'Ghidra/application.properties').write_text(
            'application.version=fixture\n')
        return directory

    def discovered_home(self, root):
        environment = dict(os.environ, HOME=str(root), USERPROFILE=str(root), PATH='')
        for key in ('GHIDRA_INSTALL_DIR', 'GHIDRA_HOME'):
            environment.pop(key, None)
        completed = subprocess.run([sys.executable, str(DOCTOR)], env=environment,
                                   capture_output=True, text=True, timeout=30)
        self.assertIn(completed.returncode, (0, 1), completed.stderr)
        return json.loads(completed.stdout)['ghidra']['home']

    def test_newest_numeric_version_wins(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name in ('ghidra_9.2.4_PUBLIC', 'ghidra_11.9_PUBLIC',
                         'ghidra_11.10_PUBLIC'):
                self.installation(root, name)
            # 11.10 > 11.9 numerically, and both are newer than 9.2.4.
            self.assertTrue(self.discovered_home(root).endswith('ghidra_11.10_PUBLIC'))
            newest = self.installation(root, 'ghidra_12.1.4_PUBLIC')
            self.assertEqual(self.discovered_home(root), str(newest))


if __name__ == '__main__':
    unittest.main()
