"""The PR limit must see an author reopening a grandfathered PR.

pr-open-limit.yml grandfathers open PRs created before the limit took
effect (the `since` cutoff), but its intake signal fires on reopened as
well as opened, and check() already distinguishes an author reopen from
a maintainer reopen. The created_at cutoff ran first, so an author with
50 newer open PRs could reopen a pre-limit PR and stay over the limit
forever: neither the intake run nor the schedule ever counted it.
"""
import json
import os
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SINCE = "2026-12-20T00:00:00+00:00"


def load_workflow():
    text = (ROOT / ".github/workflows/pr-open-limit.yml").read_text()
    lines = text.splitlines()
    start = next(i for i, line in enumerate(lines)
                 if line.strip() == "import json")
    code = "\n".join(line[10:] if line.startswith(" " * 10) else line
                     for line in lines[start:])
    payload = {"repository": {"id": 1, "full_name": "o/r",
                              "owner": {"id": 99}}}
    handle = tempfile.NamedTemporaryFile(
        "w", suffix=".json", delete=False)
    json.dump(payload, handle)
    handle.close()
    env = {"GITHUB_REPOSITORY": "o/r", "GITHUB_EVENT_NAME": "schedule",
           "GITHUB_EVENT_PATH": handle.name, "GH_TOKEN": "test"}
    old = {key: os.environ.get(key) for key in env}
    os.environ.update(env)
    try:
        namespace = {"__name__": "pr_open_limit"}
        exec(compile(code, "pr-open-limit.yml", "exec"), namespace)
    finally:
        for key, value in old.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        os.unlink(handle.name)
    return namespace


def make_pr(created, updated):
    return {"number": 500, "id": 7, "state": "open", "draft": False,
            "created_at": created, "updated_at": updated,
            "author_association": "CONTRIBUTOR",
            "user": {"id": 42, "login": "author"},
            "base": {"repo": {"id": 1}},
            "head": {"sha": "abc", "ref": "fix", "repo": {"id": 2}}}


class ReopenedGrandfatheredPrTests(unittest.TestCase):
    def run_check(self, pr, events):
        namespace = load_workflow()
        calls = []

        def api(path, method="GET", data=None):
            calls.append((method, path))
            if path.endswith("/events?per_page=100"):
                return events
            if path == "pulls/500" and method == "GET":
                return pr
            if path == "pulls/500" and method == "PATCH":
                return {"state": "closed", "id": pr["id"]}
            if path.endswith("/comments"):
                return {}
            raise AssertionError(path)

        namespace["api"] = api
        namespace["overflow"] = lambda pr: "50 open PRs, including drafts"
        namespace["team"] = lambda pr: False
        from datetime import datetime
        namespace["check"](pr, datetime.fromisoformat(SINCE))
        return calls

    def test_author_reopened_grandfathered_pr_is_closed(self):
        pr = make_pr("2026-12-01T00:00:00Z", "2026-12-25T00:00:00Z")
        events = [{"event": "reopened", "actor": {"id": 42},
                   "created_at": "2026-12-25T00:00:00Z"}]
        calls = self.run_check(pr, events)
        self.assertIn(("PATCH", "pulls/500"), calls)

    def test_untouched_grandfathered_pr_is_left_alone(self):
        pr = make_pr("2026-12-01T00:00:00Z", "2026-12-02T00:00:00Z")
        self.assertEqual(self.run_check(pr, []), [])

    def test_commented_grandfathered_pr_is_left_alone(self):
        pr = make_pr("2026-12-01T00:00:00Z", "2026-12-25T00:00:00Z")
        events = [{"event": "commented", "actor": {"id": 42},
                   "created_at": "2026-12-25T00:00:00Z"}]
        calls = self.run_check(pr, events)
        self.assertNotIn(("PATCH", "pulls/500"), calls)


if __name__ == "__main__":
    unittest.main()
