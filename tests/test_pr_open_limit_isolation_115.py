"""One failing PR must not block the rest of the PR-limit queue.

check() raises for a single bad record (an author queue that cannot be
inventoried, an unknown association, a transient API error). main()
called it in a bare loop, so the first failure aborted the run and
every later overflow PR in that queue stayed open until a later run
happened to rotate past the failing one.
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


class PrLimitIsolationTests(unittest.TestCase):
    def test_failure_is_isolated_and_reported_after_the_queue(self):
        script = load_limit_script(event="workflow_dispatch")
        script["api"] = lambda path, method="GET", data=None: [
            {"number": 11}, {"number": 12}]
        checked = []

        def check(pr, since):
            checked.append(pr["number"])
            if pr["number"] == 11:
                raise ValueError("Author inventory incomplete")

        script["check"] = check
        with self.assertRaises(RuntimeError):
            script["main"]()
        self.assertEqual(checked, [11, 12])


if __name__ == "__main__":
    unittest.main()
