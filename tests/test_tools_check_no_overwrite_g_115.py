"""--check must not overwrite the committed evidence.json it checks."""
import importlib
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))

MODULES = ['framer_writer_names_115', 'gossip_rpc_request_115', 'hardfork_hashes_receiver_115', 'hash_signature_tracker_cap_115', 'hash_signature_tracker_record_115', 'hex_digest_callers_115', 'hourly_line_framing_115', 'hyperliquid_data_files_115', 'info_request_timing_115', 'info_user_ip_future_115', 'join_initial_state_await_115', 'line_writer_consumer_115', 'line_writer_owners_115', 'linked_abci_state_115', 'locus_msgpack_fields_115', 'lu_sleep_callers_115', 'lu_unfold_channel_115', 'lu_unfold_state_115', 'mempool_txs_record_115', 'move_token_callers_115']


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
