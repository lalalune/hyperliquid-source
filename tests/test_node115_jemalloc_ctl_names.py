import importlib.util
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-002-node115-jemalloc-ctl-names/names.py"


class JemallocCtlNames(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("jemalloc_ctl_names", PACKET)
        self.packet = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.packet)

    def test_labels_follow_from_link_and_control_tree(self):
        self.packet.verify()

    def test_name_check_rejects_other_handlers(self):
        self.assertTrue(self.packet.agrees("opt_abort_ctl", ".opt.abort"))
        self.assertFalse(self.packet.agrees("opt_abort_ctl", ".opt.abort_conf"))
        self.assertFalse(self.packet.agrees("opt_lg_prof_sample_ctl", ".prof.lg_sample"))


if __name__ == "__main__":
    unittest.main()
