"""--check must not overwrite the committed evidence.json it checks."""
import importlib
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))

MODULES = ['verify_peer_115', 'locus_uar_item_115', 'field_i_stop_kind_115', 'blp_mode_call_115', 'abci_hashes_log_115', 'ctr_flag_setter_115', 'abci_hash_tree_115', 'user_value_d_115', 'user_state_value_115']


class CheckNoOverwriteTests(unittest.TestCase):
    def test_check_does_not_overwrite_committed_evidence(self):
        for name in MODULES:
            with self.subTest(module=name):
                packet = importlib.import_module(name)
                with tempfile.TemporaryDirectory() as tmp:
                    committed = Path(tmp) / 'evidence.json'
                    committed.write_bytes(b'committed\n')

                    def fake_generate(binary=None, output=None):
                        if output is not None:
                            Path(output).mkdir(parents=True, exist_ok=True)
                            (Path(output) / 'evidence.json').write_bytes(b'drifted\n')
                        return {}

                    with mock.patch.object(packet, 'PACKET', Path(tmp)), \
                            mock.patch.object(packet, 'generate', fake_generate), \
                            mock.patch.object(packet, 'render', lambda result: b'drifted\n'):
                        with self.assertRaises(SystemExit):
                            packet.main(['--check'])
                    self.assertEqual(committed.read_bytes(), b'committed\n')


if __name__ == '__main__':
    unittest.main()
