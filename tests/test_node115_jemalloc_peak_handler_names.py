import importlib.util
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-002-node115-jemalloc-peak-handler-names/names.py"


class JemallocPeakHandlerNames(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("jemalloc_peak_handler_names", PACKET)
        self.packet = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.packet)

    def test_labels_follow_from_link_order(self):
        self.packet.verify()

    def test_link_order_rule_holds_for_every_object(self):
        _, bad = self.packet.order_rule()
        self.assertEqual(bad, 0)

    def test_section_table_lists_both_handlers_with_the_target_body(self):
        sec = self.packet.sections()
        self.assertEqual(sec[232][0], "_rjem_je_peak_alloc_event_handler")
        self.assertEqual(sec[235][0], "_rjem_je_peak_dalloc_event_handler")
        self.assertEqual(sec[232][2], self.packet.BODY)
        self.assertEqual(sec[235][2], self.packet.BODY)


if __name__ == "__main__":
    unittest.main()
