"""Offline checks of RE-006-node115-transport-4of4-dec24-channel-constructors."""
import hashlib
import importlib.util
from pathlib import Path
import subprocess
import sys
import types
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-006-node115-transport-4of4-dec24-channel-constructors'


class ChannelConstructors(unittest.TestCase):
    def test_manifest_covers_the_packet(self):
        rows = [line.split('  ', 1) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines()]
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        files = {str(p.relative_to(PACKET)) for p in PACKET.rglob('*') if p.is_file() and '__pycache__' not in p.parts}
        self.assertEqual({name for _, name in rows}, files - {'MANIFEST.sha256'})

    def test_text_of_keeps_rip_relative_operands(self):
        # Only the displacement/target may be normalised away: a rip-relative
        # load into another register is a different instruction.
        try:
            import capstone  # noqa: F401
        except ImportError:
            self.skipTest('capstone required')
        stub = types.ModuleType('closure')
        stub.require = lambda ok, msg: None
        stub.uc = types.SimpleNamespace()
        stub.ROOT = ROOT
        saved = sys.modules.get('closure')
        sys.modules['closure'] = stub
        try:
            spec = importlib.util.spec_from_file_location('channel_constructors_verify', PACKET / 'verify.py')
            verify = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(verify)
        finally:
            if saved is None:
                del sys.modules['closure']
            else:
                sys.modules['closure'] = saved
        mov_rax = bytes.fromhex('488b0500000000')   # mov rax, [rip]
        mov_edi = bytes.fromhex('8b3d00000000')     # mov edi, [rip]
        mov_rax_far = bytes.fromhex('488b0534120000')
        self.assertNotEqual(verify.text_of(mov_rax), verify.text_of(mov_edi))
        self.assertEqual(verify.text_of(mov_rax), verify.text_of(mov_rax_far))
        self.assertEqual(verify.text_of(bytes.fromhex('e800000000')), ['call <target>'])

    def test_no_llvm_option_and_no_edited_tokio(self):
        text = (PACKET / 'verify.py').read_text()
        self.assertNotIn('llvm-args', text)
        self.assertNotIn('.replace(', text)
        self.assertIn("VENDOR / 'tokio-1.53.1/src/lib.rs'", text)

    @unittest.skipUnless((ROOT / 'artifacts/node/115/hl-node').exists(), 'node #115 binary required')
    def test_records_equal_the_node_and_controls_are_rejected(self):
        run = subprocess.run([sys.executable, '-B', PACKET / 'verify.py', '--self-test'], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout.count('control rejected:'), 12)
        self.assertIn('11 constructors of the right size, each with 3 instructions in another place', run.stdout)


if __name__ == '__main__':
    unittest.main()
