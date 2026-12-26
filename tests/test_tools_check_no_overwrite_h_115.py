"""--check must not overwrite the committed evidence.json it checks."""
import importlib
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))

MODULES = ['move_token_paired_sites_115', 'nonvalidator_catchup_115', 'observer_day_field_sites_115', 'observer_day_totals_115', 'observer_value_range_115', 'output_flags_origin_115', 'output_flags_path_115', 'output_setter_consumers_115', 'output_setter_state_115', 'periodic_state_path_115', 'position_decoder_callers_115', 'position_long_keys_115', 'position_m_encoder_115', 'position_m_zero_115', 'position_second_matcher_115', 'replica_cmds_last_height_115', 'replica_cmds_line_count_115', 'request_rate_limiter_observer_115', 'second_user_value_caller_115', 'second_user_value_visitor_115']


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
