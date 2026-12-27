import os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sync115 as m

def writer():
    return {"seen_error": False, "pending_sync": True,
            "io_tracer": None,
            "fs_tracer": {"target": {"use_direct_io": False}}}

def status(code, subcode=0, scope=0, state=None):
    return {"code": code, "subcode": subcode, "sev": 0,
            "retryable": False, "data_loss": False,
            "scope": scope, "state": state}

class SyncStatusByteWrap(unittest.TestCase):
    def test_flush_code_256_is_ok_byte(self):
        out = m.sync(writer(), False, flush_result=status(256),
                     sync_result=status(0))
        self.assertTrue(out["sync_internal_called"])
        self.assertFalse(out["seen_error"])
        self.assertEqual(out["status"]["code"], 0)
        self.assertFalse(out["pending_sync"])

    def test_sync_status_bytes_wrap(self):
        out = m.sync(writer(), False, flush_result=status(0),
                     sync_result=status(257, subcode=258, scope=259,
                                        state="x"))
        self.assertTrue(out["seen_error"])
        self.assertEqual(out["status"]["code"], 1)
        self.assertEqual(out["status"]["subcode"], 2)
        self.assertEqual(out["status"]["scope"], 3)

    def test_flush_failure_bytes_wrap(self):
        out = m.sync(writer(), False,
                     flush_result=status(261, subcode=260, scope=258,
                                         state="y"))
        self.assertEqual(out["status"]["code"], 5)
        self.assertEqual(out["status"]["subcode"], 4)
        self.assertEqual(out["status"]["scope"], 2)

if __name__ == "__main__":
    unittest.main()
