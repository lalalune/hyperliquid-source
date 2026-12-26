"""--check must not overwrite the committed evidence.json it checks."""
import importlib
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))

MODULES = ['shared_counter_steps_115', 'simulate_panic_height_115', 'simulate_panic_source_115', 'slow_abci_apply_block_115', 'slow_abci_block_sender_115', 'slow_abci_driver_recv_115', 'slow_abci_engine_115', 'slow_abci_runner_poll_115', 'slow_abci_step_wrapper_115', 'spot_user_states_115', 'spot_user_value_b_115', 'startup_check_flag_115', 'startup_initial_box_115', 'third_step_caller_115', 'user_state_long_names_115', 'user_states_msgpack_root_115', 'user_value_d_writer_115', 'user_value_text_writer_115', 'user_value_visitor_115', 'visor_abci_states_log_115']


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
