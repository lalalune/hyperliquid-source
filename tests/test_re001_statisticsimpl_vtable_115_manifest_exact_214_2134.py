"""Regression: research/work-items/RE-001-statisticsimpl-vtable-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-statisticsimpl-vtable-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'areequivalent-609dc40.objdump.txt', 'boundary_gen.txt', 'callers.tsv', 'census.py', 'cleanup_a0.txt', 'cleanup_a8.txt', 'configureoptions-609d0e0.objdump.txt', 'cpu_shard_pick.txt', 'delegate_getter.txt', 'deleting-dtor-6071040.objdump.txt', 'dispatch.tsv', 'export_excerpts.py', 'frames.txt', 'gen_records.py', 'get_reset_ticker.txt', 'getid-5d32a30.objdump.txt', 'getoption-609d760.objdump.txt', 'getoptionname-609d980.objdump.txt', 'getoptionsptr-5d2e090.objdump.txt', 'hist_bucket_index.txt', 'hist_id_check.txt', 'hist_locked_init.txt', 'hist_record.txt', 'hist_record_thunk.txt', 'hist_shared_init.txt', 'histogram_builder.txt', 'isinstanceof-5d2e770.objdump.txt', 'landing_pad.txt', 'lcg_seed.txt', 'locked_histogram_text.txt', 'locked_percentiles.txt', 'locked_ticker.txt', 'mutex_lock.txt', 'mutex_unlock.txt', 'optionsareequal-6095710.objdump.txt', 'parseoption-60986b0.objdump.txt', 'prepareoptions-base-6095e70.objdump.txt', 'record_hist.txt', 'record_hist_devirt.txt', 'record_tick.txt', 'records.json', 'relocations.txt', 'reset_cleanup.txt', 'reset_cleanup2.txt', 'reset_stats.txt', 'serializeoptions-base-609de80.objdump.txt', 'set_cleanup.txt', 'set_core.txt', 'set_ticker.txt', 'slot-c8-forwarder-5d48960.objdump.txt', 'slot04-emptystring-5d32560.objdump.txt', 'slot08-emptystatus-60956f0.objdump.txt', 'slot18-emptystring-5d2ca10.objdump.txt', 'slotf0.txt', 'stats_ctor.txt', 'stats_dtor.txt', 'stats_name.txt', 'ticker_getter.txt', 'tostring.txt', 'validateoptions-6096790.objdump.txt', 'verify.py', 'vtables.tsv']", src)
if __name__ == "__main__":
    unittest.main()
