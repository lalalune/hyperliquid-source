import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))

import question_registry as q
def rev(state,when,user='a'):
    return {'state':state,'commit_id':'h','submitted_at':when,'user':{'login':user}}
class T(unittest.TestCase):
    def test_comment_does_not_withdraw_approval(self):
        rows=[rev('APPROVED','2026-01-01T00:00:00Z'),rev('COMMENTED','2026-01-02T00:00:00Z')]
        self.assertEqual(q._current_review_states(rows,'h'),{'APPROVED'})
    def test_comment_does_not_withdraw_changes(self):
        rows=[rev('CHANGES_REQUESTED','2026-01-01T00:00:00Z'),rev('COMMENTED','2026-01-02T00:00:00Z')]
        self.assertEqual(q._current_review_states(rows,'h'),{'CHANGES_REQUESTED'})
    def test_dismissed_withdraws(self):
        rows=[rev('APPROVED','2026-01-01T00:00:00Z'),rev('DISMISSED','2026-01-02T00:00:00Z')]
        self.assertEqual(q._current_review_states(rows,'h'),{'DISMISSED'})
if __name__=='__main__': unittest.main()
