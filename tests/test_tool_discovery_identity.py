"""Tool-discovery identity controls for doctor, gnu_binutils and ghidra_plan.

Discovery used to attest to a name rather than a tool: any program exiting
0 was `available`, any banner mentioning "GNU" was GNU binutils (including
LLVM's, a negation, and GNU readelf answering for objdump), a Windows-only
Ghidra tree counted on POSIX, digits buried in a directory name outranked
real Ghidra releases, a non-executable LLVM_OBJDUMP file was returned as
found, a broken git-lfs shim masked a working `git lfs`, and a malformed
application.properties could crash the preflight. Canonical banners and
layouts are the positive controls throughout.
"""
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import doctor
from doctor import locate_ghidra, locate_llvm, probe, probe_git_lfs, probe_gnu, report
from ghidra_plan import render_import_plan
from gnu_binutils import gnu_tool


def stage_tool(directory, name, body, mode=0o755):
    tool = Path(directory) / name
    tool.parent.mkdir(parents=True, exist_ok=True)
    tool.write_text(body)
    tool.chmod(mode)
    return tool


def echo_tool(directory, name, *lines):
    body = '#!/bin/sh\n' + ''.join(f'echo "{line}"\n' for line in lines)
    return stage_tool(directory, name, body)


class GnuIdentityTests(unittest.TestCase):
    def check_both(self, line, available):
        with tempfile.TemporaryDirectory() as directory:
            echo_tool(directory, 'objdump', line)
            with mock.patch.dict(os.environ, {'PATH': directory}):
                result = probe_gnu('objdump')
                path, _reason = gnu_tool('objdump')
        self.assertEqual(result['available'], available, line)
        self.assertEqual(path is not None, available, line)
        if not available:
            self.assertIn('hint', result)

    def test_canonical_gnu_banners_are_available(self):
        for line in ('GNU objdump (GNU Binutils) 2.44',
                     'GNU objdump (GNU Binutils for Ubuntu) 2.42',
                     'GNU objdump 2.44'):
            with self.subTest(line=line):
                self.check_both(line, True)

    def test_mentions_negations_and_sibling_tools_are_not_gnu(self):
        for line in ('GNU readelf (GNU Binutils) 2.44',
                     'Not GNU objdump at all',
                     'LLVM objdump, GNU-compatible output',
                     'Apple LLVM version 21.0.0',
                     'GNU objdump',
                     'xGNU objdump (GNU Binutils) 2.44',
                     'GNU objdump (GNU Binutils) banana'):
            with self.subTest(line=line):
                self.check_both(line, False)

    def test_blank_first_line_does_not_hide_the_banner(self):
        with tempfile.TemporaryDirectory() as directory:
            echo_tool(directory, 'objdump', '', 'GNU objdump (GNU Binutils) 2.44')
            with mock.patch.dict(os.environ, {'PATH': directory}):
                result = probe_gnu('objdump')
                path, line = gnu_tool('objdump')
        self.assertTrue(result['available'])
        self.assertEqual(result['version'], 'GNU objdump (GNU Binutils) 2.44')
        self.assertIsNotNone(path)
        self.assertEqual(line, 'GNU objdump (GNU Binutils) 2.44')


class ProbeIdentityTests(unittest.TestCase):
    def probe_line(self, name, line):
        with tempfile.TemporaryDirectory() as directory:
            tool = echo_tool(directory, name, line)
            return probe(name, [str(tool), '--version'])

    def test_canonical_banners_are_available(self):
        for name, line in [('python', 'Python 3.12.4'),
                           ('git', 'git version 2.44.0'),
                           ('git', 'git version 2.39.2 (Apple Git-143)'),
                           ('gpg', 'gpg (GnuPG) 2.4.5'),
                           ('rg', 'ripgrep 14.1.0'),
                           ('git-lfs', 'git-lfs/3.5.1 (GitHub; linux amd64; go 1.21.7)')]:
            with self.subTest(name=name, line=line):
                self.assertTrue(self.probe_line(name, line)['available'])

    def test_impostor_and_silent_tools_are_not_available(self):
        for name, line in [('git', 'hello world'), ('rg', 'banana'),
                           ('gpg', 'gpg (NotGnuPG) 2.4.5'),
                           ('python', 'Python banana')]:
            with self.subTest(name=name, line=line):
                self.assertFalse(self.probe_line(name, line)['available'])
        with tempfile.TemporaryDirectory() as directory:
            tool = stage_tool(directory, 'rg', '#!/bin/sh\nexit 0\n')
            self.assertFalse(probe('rg', [str(tool), '--version'])['available'])

    def test_java_and_llvm_banners_are_read_where_they_print(self):
        with tempfile.TemporaryDirectory() as directory:
            java = stage_tool(directory, 'java',
                              '#!/bin/sh\necho \'openjdk version "21.0.3" 2024-04-16\' >&2\n')
            self.assertTrue(probe('java', [str(java), '-version'])['available'])
            llvm = echo_tool(directory, 'llvm-objdump',
                             'LLVM (http://llvm.org/):', '  LLVM version 18.1.3')
            self.assertTrue(probe('llvm-objdump', [str(llvm), '--version'])['available'])
            fake = echo_tool(directory, 'llvm-objdump', 'LLVM (http://llvm.org/):')
            self.assertFalse(probe('llvm-objdump', [str(fake), '--version'])['available'])
            # Debian/Ubuntu llvm-objdump brands its banner like Apple/Homebrew:
            # the distro name precedes `LLVM version`, with no llvm.org line.
            for banner in ('Ubuntu LLVM version 18.1.3',
                           'Debian LLVM version 17.0.6'):
                distro = echo_tool(directory, 'llvm-objdump', banner,
                                   '  Optimized build.')
                result = probe('llvm-objdump', [str(distro), '--version'])
                self.assertTrue(result['available'], banner)
                self.assertEqual(result['version'], banner)
            for banner in ('Banana LLVM version 18.1.3',
                           'Ubuntu LLVM version banana'):
                impostor = echo_tool(directory, 'llvm-objdump', banner)
                self.assertFalse(
                    probe('llvm-objdump', [str(impostor), '--version'])['available'],
                    banner)

    def test_java_picked_up_options_lines_do_not_hide_the_version(self):
        # A JVM with JAVA_TOOL_OPTIONS/_JAVA_OPTIONS/JDK_JAVA_OPTIONS
        # set prints "Picked up ..._OPTIONS: ..." on stderr before
        # its version; that working java must still be available,
        # with the version line (not the announcement) reported.
        with tempfile.TemporaryDirectory() as directory:
            java = stage_tool(
                directory, 'java',
                '#!/bin/sh\n'
                'echo \'Picked up JAVA_TOOL_OPTIONS: -Xmx512m\' >&2\n'
                'echo \'Picked up _JAVA_OPTIONS: -Xms256m\' >&2\n'
                'echo \'NOTE: Picked up JDK_JAVA_OPTIONS: --add-opens=x\' >&2\n'
                'echo \'openjdk version "21.0.3" 2024-04-16\' >&2\n')
            result = probe('java', [str(java), '-version'])
            self.assertTrue(result['available'])
            self.assertEqual(result['version'],
                             'openjdk version "21.0.3" 2024-04-16')
            impostor = stage_tool(
                directory, 'java2',
                '#!/bin/sh\n'
                'echo \'Picked up JAVA_TOOL_OPTIONS: -Xmx512m\' >&2\n'
                'echo \'banana\' >&2\n')
            self.assertFalse(probe('java', [str(impostor), '-version'])['available'])

    def test_rustup_must_answer_as_the_requested_rustc(self):
        with tempfile.TemporaryDirectory() as directory:
            tool = echo_tool(directory, 'rustc', 'rustc 1.95.0 (59807616e 2025-04-14)')
            self.assertTrue(probe('rust-1.95.0', [str(tool), '--version'])['available'])
            self.assertFalse(probe('rust-1.94.1', [str(tool), '--version'])['available'])

    def test_malformed_commands_are_unavailable_not_executed(self):
        for command in ('git --version', [], [None, '--version'], [''], [42]):
            with self.subTest(command=command):
                self.assertFalse(probe('git', command)['available'])


class GitLfsDiscoveryTests(unittest.TestCase):
    def test_broken_shim_does_not_mask_git_lfs(self):
        with tempfile.TemporaryDirectory() as directory:
            stage_tool(directory, 'git-lfs', '#!/bin/sh\nexit 1\n')
            echo_tool(directory, 'git', 'git-lfs/3.5.1 (GitHub; linux amd64; go 1.21.7)')
            with mock.patch.dict(os.environ, {'PATH': directory}):
                result = probe_git_lfs()
        self.assertTrue(result['available'])
        self.assertIn('git-lfs/3.5.1', result['version'])

    def test_impostor_shim_does_not_mask_git_lfs(self):
        with tempfile.TemporaryDirectory() as directory:
            echo_tool(directory, 'git-lfs', 'banana')
            echo_tool(directory, 'git', 'git-lfs/3.5.1 (GitHub; linux amd64; go 1.21.7)')
            with mock.patch.dict(os.environ, {'PATH': directory}):
                self.assertTrue(probe_git_lfs()['available'])


class LlvmDiscoveryTests(unittest.TestCase):
    def test_non_executable_named_file_is_not_found(self):
        with tempfile.TemporaryDirectory() as directory:
            tool = stage_tool(directory, 'llvm-objdump', 'not a program\n', mode=0o644)
            with mock.patch.dict(os.environ, {'LLVM_OBJDUMP': str(tool), 'PATH': directory}):
                self.assertIsNone(locate_llvm())

    def test_executable_named_file_and_blank_env(self):
        with tempfile.TemporaryDirectory() as directory:
            tool = echo_tool(directory, 'llvm-objdump', 'LLVM version 18.1.3')
            with mock.patch.dict(os.environ, {'LLVM_OBJDUMP': str(tool)}):
                self.assertEqual(locate_llvm(), str(tool))
            with mock.patch.dict(os.environ, {'LLVM_OBJDUMP': '  ', 'PATH': directory}):
                self.assertEqual(locate_llvm(), str(tool))


def stage_ghidra(directory, launcher='support/analyzeHeadless', properties=None):
    stage_tool(directory, launcher, 'fixture; never execute\n', mode=0o644)
    if properties is not None:
        path = Path(directory) / 'Ghidra/application.properties'
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(properties)
    return Path(directory)


@unittest.skipIf(os.name == 'nt', 'POSIX launcher spellings')
class GhidraDiscoveryTests(unittest.TestCase):
    def env(self, home, **overrides):
        environment = dict(os.environ, HOME=str(home), USERPROFILE=str(home))
        for key in ('GHIDRA_INSTALL_DIR', 'GHIDRA_HOME'):
            environment.pop(key, None)
        environment.update(overrides)
        return mock.patch.dict(os.environ, environment, clear=True)

    def test_windows_only_tree_is_not_available_on_posix(self):
        with tempfile.TemporaryDirectory() as directory:
            ghidra = stage_ghidra(Path(directory) / 'win', 'support/analyzeHeadless.bat')
            with self.env(directory, GHIDRA_INSTALL_DIR=str(ghidra)):
                self.assertIsNone(locate_ghidra())

    def test_blank_explicit_dir_falls_through_to_legacy(self):
        with tempfile.TemporaryDirectory() as directory:
            legacy = stage_ghidra(Path(directory) / 'legacy')
            with self.env(directory, GHIDRA_INSTALL_DIR='  ', GHIDRA_HOME=str(legacy)):
                self.assertEqual(locate_ghidra(), legacy)

    def test_only_canonical_release_directories_are_discovered(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory) / '.local/share/rea-tools'
            for name in ('ghidra_x99_PUBLIC', 'ghidra_1beta2_PUBLIC',
                         'ghidra_9.2.4_PUBLIC', 'ghidra_12.1.4_PUBLIC'):
                stage_ghidra(base / name)
            with self.env(directory):
                self.assertEqual(locate_ghidra(), base / 'ghidra_12.1.4_PUBLIC')

    def test_properties_spellings_do_not_crash_or_go_stale(self):
        cases = [
            (b'application.version=fixture-selected\n', 'fixture-selected'),
            (b'application.version=9.0\napplication.version=12.1\n', '12.1'),
            (b'application.version = 12.1 \n', '12.1'),
            (b'application.version: 12.1\n', '12.1'),
            (b'\xef\xbb\xbfapplication.version=12.1\n', '12.1'),
            (b'#application.version=9.0\napplication.version=12.1\n', '12.1'),
            (b'application.version 12.1\n', '12.1'),
            (b'application.version\t12.1\n', '12.1'),
            (b'application\\.version=12.1\n', '12.1'),
            (b'application.versio\\u006e=12.1\n', '12.1'),
            (b'application.version=12\\u002e1\n', '12.1'),
            (b'application.versio\\u006=12.1\n', None),
            (b'application.version=12.\\\n 1\n', '12.1'),
            (b'#application.version 9.0\napplication.version 12.1\n', '12.1'),
            (b'application.version=\n', None),
            (b'other=1\n', None),
        ]
        for properties, expected in cases:
            with self.subTest(properties=properties):
                with tempfile.TemporaryDirectory() as directory:
                    ghidra = stage_ghidra(Path(directory) / 'g', properties=properties)
                    with self.env(directory, GHIDRA_INSTALL_DIR=str(ghidra)), \
                            mock.patch.object(doctor, 'probe',
                                              side_effect=lambda n, c, env=None: {'name': n, 'available': True, 'version': 'ok'}), \
                            mock.patch.object(doctor, 'probe_git_lfs',
                                              return_value={'name': 'git-lfs', 'available': True}):
                        result = report()['ghidra']
                self.assertTrue(result['available'])
                self.assertEqual(result['version'], expected)

    def test_non_utf8_properties_do_not_crash_the_preflight(self):
        with tempfile.TemporaryDirectory() as directory:
            ghidra = stage_ghidra(Path(directory) / 'g',
                                  properties=b'application.version=12.1\xff\n')
            with self.env(directory, GHIDRA_INSTALL_DIR=str(ghidra)), \
                    mock.patch.object(doctor, 'probe',
                                      side_effect=lambda n, c, env=None: {'name': n, 'available': True, 'version': 'ok'}), \
                    mock.patch.object(doctor, 'probe_git_lfs',
                                      return_value={'name': 'git-lfs', 'available': True}):
                result = report()['ghidra']
        self.assertTrue(result['available'])
        self.assertTrue(result['version'].startswith('12.1'))


class GhidraPlanNameTests(unittest.TestCase):
    def test_project_name_is_one_component(self):
        with tempfile.TemporaryDirectory() as directory:
            root = stage_ghidra(Path(directory) / 'g')
            for name in ('../evil', 'a/b', 'a\\b', '-import', '', '.', '..',
                         'name with space', 'name\nnext', None):
                with self.subTest(name=name):
                    with self.assertRaises(ValueError):
                        render_import_plan(root, Path(directory) / 'p', name,
                                           Path(directory) / 'bin',
                                           Path(directory) / 'log', windows=False)
            text = render_import_plan(root, Path(directory) / 'p',
                                      'hl-node-115-abcdef012345',
                                      Path(directory) / 'bin',
                                      Path(directory) / 'log', windows=False)
            self.assertIn('hl-node-115-abcdef012345', text)


if __name__ == '__main__':
    unittest.main()
