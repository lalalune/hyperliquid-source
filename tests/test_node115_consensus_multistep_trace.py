"""RE-008-node115-consensus-multistep-trace: re-derive the #115 multi-step consensus traces."""

import importlib.util
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-consensus-multistep-trace"


def load():
    spec = importlib.util.spec_from_file_location("re008_multistep_trace", PACKET / "verify.py")
    module = importlib.util.module_from_spec(spec)
    sys.dont_write_bytecode = True
    spec.loader.exec_module(module)
    return module


class MultistepTrace(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.trace = load()
        cls.texts = cls.trace.derive(cls.trace.x.load_image())

    def test_retained_tables_reproduce(self):
        for name, text in self.texts.items():
            self.assertEqual((PACKET / name).read_text(encoding="utf-8"), text, name)

    def test_trace_properties(self):
        rows = {r[0]: r for r in (line.split("\t") for line in self.texts["trace.tsv"].splitlines()[1:])}
        self.assertEqual(len(rows), 412)
        # Equivocating certificates are reported against the first hash and never stored.
        self.assertTrue(rows["A04"][17].startswith("conflict:2:b2x:b2"))
        self.assertIn("2=b2", rows["A04"][9])
        # A repeated local timeout queues again; the last TC follows a TC advance.
        self.assertEqual((rows["A06"][16], rows["A07"][16], rows["A10"][16]), ("2", "2,2", "2,2,2,3"))
        # A QC advance after a TC stores None.
        self.assertEqual((rows["A09"][12], rows["A11"][12]), ("round=3", "none"))
        # Eviction forgets a round; a restart forgets every round.
        self.assertNotIn("conflict", rows["B06"][17])
        self.assertNotIn("conflict", rows["A19"][17])
        self.assertTrue(rows["B07"][17].startswith("conflict:4:b4x:b4"))
        # The 65th round moves the map to the tree form, which still detects conflicts.
        self.assertTrue(rows["C64"][9].startswith("ring:") and rows["C65"][9].startswith("tree1:"))
        self.assertTrue(rows["C68"][17].startswith("conflict:10:c10x:c10"))
        # Votes: one per round, queued behind the timeouts; a conflicting proposal in the voted
        # round is refused; the QC for the voted round leaves the earliest vote time, so the
        # next round votes at once; a timeout stops the vote; the lower-key candidate decides.
        self.assertEqual([rows[i][3] for i in ("D04", "D05", "D07", "D09", "D12", "D20", "D22")],
                         ["vote", "pacing", "voted", "voted", "vote", "timed_out", "no_block"])
        self.assertEqual(rows["D26"][16], "1,1,2,2,1")
        self.assertEqual((rows["D30"][3], rows["D32"][3], rows["D36"][3], rows["D38"][3]),
                         ("time_order", "vote", "parent_missing", "parent_missing"))
        self.assertEqual((rows["D10"][14], rows["D39"][14]), ("0xfd55ea:100:50000000", "0xfd55ea:100:400000000"))
        self.assertEqual((rows["D42"][3], rows["D46"][3], rows["D50"][3]), ("drift", "vote", "drift"))
        # Registration 0x2e1da10: the first insertion turns the ring into a tree; a duplicate is
        # refused; a second block for a round is refused until its hash is certified, then
        # displaces the pending one (whose child stays and loses its parent); a missing ancestor
        # does not stop the registration; the committed round bounds staleness.
        self.assertEqual((rows["E02"][3], rows["E02"][18], rows["E03"][3]), ("ok:0", "tree0:b1/1", "not_new"))
        self.assertEqual([rows[i][3] for i in ("E10", "E12", "E13", "E14", "E16", "E18")],
                         ["conflict", "ok:1", "conflict", "conflict", "parent_missing", "ok:1"])
        self.assertIn("liner:evicting_displaced_block", rows["E12"][17])
        self.assertEqual(rows["E12"][18], "tree0:b1/1,b3c/3,b2y/2")
        self.assertTrue(rows["E22"][17].startswith("lazy_once;") and rows["E22"][3] == "ok:0")
        self.assertEqual((rows["E25"][3], rows["E26"][3], rows["E32"][3]), ("stale:1:2", "conflict", "conflict"))
        # Commit 0x2e157c0: a missing certified block or parent is requested (reason 0); the two-chain
        # rule commits the parent and its uncommitted ancestors, queues them oldest first and prunes
        # pending blocks below the new committed round; an equal round only prunes; a missing
        # ancestor aborts (reason 2); every commit ends with the vote.
        self.assertTrue(rows["F02"][17].startswith("request:0:g0"))
        self.assertEqual((rows["F08"][3], rows["F08"][16]), ("vote", "1"))
        self.assertEqual((rows["F12"][16], rows["F12"][18], rows["F12"][19]), ("1,0=b1,0=b2", "tree0:b3/3,b2/2", "2"))
        self.assertEqual(rows["F13"][17], "hash:0;drop_set;proposer:4:1003")
        self.assertEqual((rows["F20"][18], rows["F20"][19]), ("tree0:b5/5,b6/6", "5"))
        self.assertTrue(rows["F23"][17].startswith("request:0:b6z"))
        self.assertTrue(rows["F28"][17].startswith("hash:0;lazy;request:2:b6z") and rows["F28"][19] == "5")
        # TC-justified blocks: a block round is the TC round + 1; the vote names the linking QC
        # round (the extra QC when present); a certified block whose round skips its parent's
        # successor commits nothing; its child commits it and its ancestors.
        self.assertEqual(rows["G07"][18], "tree0:b4t/4,b1/1,b2/2")
        self.assertTrue(rows["G10"][17].endswith("proposer:5:1;drop_justification;drift:0.0;vote:4:2:1:b0:other"))
        self.assertEqual((rows["G12"][17], rows["G12"][19]), ("proposer:5:1004", "0"))
        self.assertEqual((rows["G16"][16], rows["G16"][18], rows["G16"][19]),
                         ("1,0=b1,0=b2,0=b4t", "tree0:b5/5,b4t/4", "4"))
        self.assertEqual(rows["G17"][3], "stale:3:4")
        self.assertTrue(rows["G23"][17].endswith("vote:8:6:5:b0:self"))
        self.assertEqual((rows["G26"][17], rows["G26"][19]), ("proposer:10:1008", "4"))
        self.assertEqual((rows["G29"][16], rows["G29"][18], rows["G29"][19]),
                         ("1,0=b1,0=b2,0=b4t,1,0=b5,0=b6,0=b8x", "tree0:b9/9,b8x/8", "8"))
        # Transactions (trace H): unknown hashes are recorded and stored; a hash in neither map
        # stops the vote (reason 3); the second batch loop refuses a disallowed broadcaster (error
        # tag 38), a used (broadcaster, nonce) (tag 39), a committed hash, an uncommitted
        # ancestor's hash and more than 5,000,000 size words; the commit removes the committed
        # batches, records hashes and nonces, drops expired unreferenced batches and aborts on a
        # missing batch (reason 1).
        self.assertIn("liner:store_block_unknown_tx_hashes;send:b2", rows["H06"][17])
        self.assertEqual([rows[i][3] for i in ("H07", "H10", "H12", "H27", "H29", "H31", "H36", "H38", "H42")],
                         ["vote", "tx_missing", "vote", "batch_refused", "batch_refused", "batch_refused",
                          "batch_refused", "vote", "batch_refused"])
        self.assertTrue(rows["H27"][17].endswith("drop_error:38;drop_set"))
        self.assertTrue(rows["H29"][17].endswith("drop_error:39;drop_set"))
        self.assertIn("gauge:1:4;gauge:2:1000", rows["H16"][17])
        self.assertIn("hist:21:4.55;hist:21:10.05", rows["H16"][17])
        self.assertIn("drop_batch:x1;liner:dropping_txs", rows["H16"][17])
        self.assertEqual(rows["H16"][20], "first:x3/1,x2/1|committed:t2,u1,t1,t3|nonces:p/1=t1,p/2=t2,p/3=t3,p/4=u1")
        self.assertTrue(rows["H19"][17].startswith("hash:0;free:80;request:1:") and rows["H19"][19] == "2")
        # Admission (trace I, 0x2e1a120): error tags 35 duplicate, 37 undecodable, 38 broadcaster,
        # 36 committed, 39 (broadcaster, nonce) with the committed hash; the 0xdc fast path admits a
        # broadcaster outside the set; the weight sums the actions; the second map is not consulted
        # and 0x2e210f0 then drops its uncarried batch.
        errors = {i: [e for e in rows[i][17].split(";") if e.startswith("add_tx:")] for i in rows if i.startswith("I")}
        self.assertEqual([errors[i] for i in ("I04", "I06", "I07", "I20", "I21", "I22")],
                         [["add_tx:err:35:t1"], ["add_tx:err:37:z1"], ["add_tx:err:38:v1:q"],
                          ["add_tx:err:36:t1"], ["add_tx:err:39:t5:t1"], ["add_tx:err:39:t6:v2"]])
        self.assertIn("inserted:v2:0xfd55ea:100:0:4:q:1", rows["I08"][17])
        self.assertTrue(rows["I05"][17].endswith(":2:p:7") and rows["I09"][17].endswith(":5:p:2"))
        self.assertIn("gauge:1:4;gauge:2:730", rows["I19"][17])
        self.assertIn("add_tx:ok:w1", rows["I28"][17])
        self.assertIn("drop_batch:w1;", rows["I28"][17])
        self.assertTrue(rows["I28"][20].startswith("first:t7/2,w1/2|committed:"))
        # More than 64 transactions (trace J): the 65th admission moves the first map to a B-tree,
        # where a duplicate is still found (35); committing 65 hashes moves the committed-hash set and
        # the (broadcaster, nonce) map to B-trees and returns the shrinking first map to a ring; the
        # committed (36) and (broadcaster, nonce) (39) refusals and the vote's tree search follow.
        self.assertNotIn("form:", rows["J66"][17])
        self.assertIn("form:first:tree1", rows["J67"][17])
        self.assertIn("add_tx:err:35:n65", rows["J68"][17])
        self.assertEqual(rows["J70"][3], "vote")
        self.assertIn("gauge:1:65;gauge:2:6500", rows["J77"][17])
        for form in ("form:first:ring31", "form:committed:tree1", "form:nonces:tree1"):
            self.assertIn(form, rows["J77"][17])
        self.assertEqual([[e for e in rows[i][17].split(";") if e.startswith("add_tx:")] for i in ("J78", "J79", "J80")],
                         [["add_tx:err:36:n7"], ["add_tx:err:39:m2:n40"], ["add_tx:ok:m3"]])
        self.assertEqual([rows[i][3] for i in ("J83", "J88", "J90")], ["vote", "batch_refused", "batch_refused"])
        self.assertTrue(rows["J88"][17].endswith("drop_error:39;drop_set"))
        self.assertTrue(rows["J90"][17].endswith("hash:0;drop_set"))

    def test_controls_detected(self):
        controls = [line.split("\t") for line in self.texts["controls.tsv"].splitlines()[1:]]
        self.assertEqual(len(controls), 54)
        for row in controls:
            self.assertGreater(int(row[5]), 0, row[0])


if __name__ == "__main__":
    unittest.main()
