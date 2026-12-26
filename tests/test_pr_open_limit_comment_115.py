"""A failed close must not re-post the limit comment every run.

check() posts the explanation comment and only then PATCHes the PR
closed. If the PATCH fails (transient API error, unconfirmed closure)
the PR stays open, the next scheduled run reaches the same code, and
the contributor gets another identical comment every 15 minutes until
a close finally succeeds.
"""
import json
import os
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_limit_script(event="schedule"):
    """Exec the Python embedded in pr-open-limit.yml with a stub payload."""
    workflow = (ROOT / ".github/workflows/pr-open-limit.yml").read_text()
    marker = "        run: |\n"
    block = workflow.split(marker, 1)[1]
    lines = []
    for line in block.splitlines():
        if line.startswith("          "):
            lines.append(line[10:])
        elif not line.strip():
            lines.append("")
        else:
            break
    payload = {"repository": {"id": 7, "full_name": "o/r",
                              "owner": {"id": 1}}, "inputs": {}}
    with tempfile.NamedTemporaryFile(
            "w", suffix=".json", delete=False) as handle:
        json.dump(payload, handle)
        event_path = handle.name
    env = {"GITHUB_REPOSITORY": "o/r", "GITHUB_EVENT_NAME": event,
           "GITHUB_EVENT_PATH": event_path, "GH_TOKEN": "test"}
    old = {key: os.environ.get(key) for key in env}
    os.environ.update(env)
    try:
        namespace = {"__name__": "pr_open_limit"}
        exec(compile("\n".join(lines), "pr-open-limit.yml", "exec"),
             namespace)
    finally:
        for key, value in old.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        os.unlink(event_path)
    return namespace


MESSAGE = (
    "This repository allows 50 open PRs, including drafts per outside "
    "contributor, including regular contributors. Please add related "
    "fixes and tests to an existing PR, or withdraw work you cannot "
    "finish. This limit carries no Points debit. If the count or your "
    "role is wrong, reply here for maintainer review.")


def pull_request():
    return {"id": 99, "number": 60, "state": "open", "draft": False,
            "created_at": "2026-12-26T00:00:00+00:00",
            "user": {"id": 42, "login": "outsider"},
            "author_association": "NONE",
            "base": {"repo": {"id": 7}},
            "head": {"sha": "abc", "ref": "fix", "repo": {"id": 8}}}


class PrLimitCommentTests(unittest.TestCase):
    def run_check(self, comments):
        from datetime import datetime, timezone
        script = load_limit_script()
        script["overflow"] = lambda pr: "50 open PRs, including drafts"
        script["team"] = lambda pr: False
        calls = []

        def api(path, method="GET", data=None):
            calls.append((method, path))
            if path.startswith("issues/60/events"):
                return []
            if path.startswith("issues/60/comments") and method == "GET":
                return comments
            if path == "pulls/60" and method == "GET":
                return pull_request()
            if path == "pulls/60" and method == "PATCH":
                return {"id": 99, "state": "closed"}
            return {}

        script["api"] = api
        since = datetime(2026, 12, 25, tzinfo=timezone.utc)
        script["check"](pull_request(), since)
        return calls

    def test_existing_bot_comment_is_not_posted_again(self):
        calls = self.run_check(
            [{"body": MESSAGE, "user": {"login": "github-actions[bot]"}}])
        self.assertNotIn(("POST", "issues/60/comments"), calls)
        self.assertIn(("PATCH", "pulls/60"), calls)

    def test_first_overflow_still_comments_then_closes(self):
        calls = self.run_check([])
        self.assertIn(("POST", "issues/60/comments"), calls)
        self.assertIn(("PATCH", "pulls/60"), calls)


if __name__ == "__main__":
    unittest.main()
