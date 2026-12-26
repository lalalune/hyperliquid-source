"""--check must not overwrite the committed evidence.json it checks."""
import importlib
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))

MODULES = ['abci_box_layouts_115', 'abci_digest_hash_115', 'abci_digest_quorum_log_115', 'abci_dual_step_flag_115', 'abci_hash_tree_encoding_115', 'abci_hashes_tree_json_115', 'abci_layout_selection_115', 'abci_step_names_115', 'abci_step_observer_115', 'abci_step_observer_catalogue_115', 'abci_step_observer_flush_115', 'abci_step_observer_logdir_115', 'abci_step_observer_record_115', 'abci_step_observer_window_115', 'abci_step_observer_writer_115', 'abci_step_observer_x50_115', 'abci_step_timer_115', 'begin_block_cursor_115', 'begin_block_key_action_115', 'block_step_sampler_items_115']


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
                        return {'census': {}}

                    with mock.patch.object(packet, 'PACKET', Path(tmp)), \
                            mock.patch.object(packet, 'generate', fake_generate), \
                            mock.patch.object(packet, 'render', lambda result: b'drifted\n'):
                        with self.assertRaises(SystemExit):
                            packet.main(['--check'])
                    self.assertEqual(committed.read_bytes(), b'committed\n')


if __name__ == '__main__':
    unittest.main()
