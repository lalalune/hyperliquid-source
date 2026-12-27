import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))

import json
import question_registry as q
class T(unittest.TestCase):
    def test_team_only_request_counts(self):
        raw=json.dumps({'users':[],'teams':[{'slug':'reviewers'}]})
        self.assertEqual(q._gh_requested_reviewers(raw,1),['team:reviewers'])
    def test_users_still_listed(self):
        raw=json.dumps({'users':[{'login':'a'}],'teams':[]})
        self.assertEqual(q._gh_requested_reviewers(raw,1),['a'])
if __name__=='__main__': unittest.main()
