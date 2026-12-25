"""--check must not overwrite the committed evidence.json it checks."""
import importlib
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))

MODULES = ['block_step_sampler_state_115', 'bucket_guard_constants_115', 'bucket_guard_names_115', 'catchup_initial_state_115', 'clearinghouse_field_58_115', 'clearinghouse_fields_115', 'clearinghouse_list_115', 'clearinghouse_user_states_115', 'counter_height_invariant_115', 'digest_quorum_entries_115', 'digest_quorum_entry_builder_115', 'digest_quorum_store_115', 'digest_quorum_vote_insert_115', 'digest_quorum_vote_item_115', 'digest_quorum_votes_115', 'engine_tag_counter_115', 'exchange_misc_offsets_115', 'exchange_misc_readers_115', 'exchange_msc_fields_115', 'fast_abci_engine_115']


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
