from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import doctor


class RustupProbeIsReadOnly(unittest.TestCase):
    """`make doctor` must report a missing pinned toolchain, not install it.

    `rustup run <version> rustc --version` auto-installs a missing
    toolchain by default (RUSTUP_AUTO_INSTALL defaults to 1), so the
    read-only preflight downloaded and wrote into ~/.rustup -- with the
    10-second probe timeout killing the install partway. The rust probes
    must carry RUSTUP_AUTO_INSTALL=0; other probes keep the ambient env.
    """

    def _report_with_fake_tools(self):
        calls = []

        def fake_run(command, **kwargs):
            calls.append((list(command), kwargs))
            joined = ' '.join(command)
            if 'rustc' in command:
                version = command[command.index('run') + 1]
                stdout = f'rustc {version} (000000000 2026-01-01)\n'
            elif 'git-lfs' in joined or command[1:2] == ['lfs']:
                stdout = 'git-lfs/3.4.1 (GitHub; linux amd64)\n'
            elif command[0].endswith('git'):
                stdout = 'git version 2.43.0\n'
            elif command[0].endswith('gpg'):
                stdout = 'gpg (GnuPG) 2.4.4\n'
            elif command[0].endswith('rg'):
                stdout = 'ripgrep 14.1.0\n'
            elif command[0].endswith('objdump') and 'llvm' not in command[0]:
                stdout = 'GNU objdump (GNU Binutils) 2.42\n'
            elif command[0].endswith('readelf'):
                stdout = 'GNU readelf (GNU Binutils) 2.42\n'
            elif 'llvm-objdump' in command[0]:
                stdout = 'LLVM (http://llvm.org/):\n  LLVM version 18.1.3\n'
            elif command[0].endswith('java'):
                stdout = 'openjdk version "21.0.1" 2023-10-17\n'
            else:  # sys.executable --version
                stdout = 'Python 3.12.1\n'
            return subprocess.CompletedProcess(command, 0, stdout, '')

        with patch.object(doctor.shutil, 'which',
                          side_effect=lambda name: f'/usr/bin/{name}'), \
                patch.object(doctor, 'locate_llvm',
                             return_value='/usr/bin/llvm-objdump'), \
                patch.object(doctor, 'locate_ghidra', return_value=None), \
                patch.object(doctor.subprocess, 'run', side_effect=fake_run):
            report = doctor.report()
        return report, calls

    def test_rust_probes_disable_rustup_auto_install(self):
        report, calls = self._report_with_fake_tools()
        rust_calls = [(cmd, kw) for cmd, kw in calls if 'rustc' in cmd]
        self.assertEqual([cmd[2] for cmd, _ in rust_calls],
                         ['1.94.1', '1.95.0'])
        for command, kwargs in rust_calls:
            self.assertEqual(kwargs['env']['RUSTUP_AUTO_INSTALL'], '0',
                             f'{command} would auto-install a missing '
                             'toolchain during the read-only preflight')
        rust = [t for t in report['optional_tools']
                if t['name'].startswith('rust-')]
        self.assertEqual([t['available'] for t in rust], [True, True])

    def test_other_probes_keep_ambient_environment(self):
        _, calls = self._report_with_fake_tools()
        for command, kwargs in calls:
            if 'rustc' not in command:
                self.assertIsNone(kwargs.get('env'), command)


if __name__ == '__main__':
    unittest.main()
