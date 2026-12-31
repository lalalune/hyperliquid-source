"""pr-open-limit-dispatch-number-respelling: regression test (seri227)."""
import json
import os
import tempfile
import unittest
from pathlib import Path

TARGET = (Path(__file__).resolve().parents[1]
          / ".github/workflows/pr-open-limit.yml")


def load(number):
    lines = TARGET.read_text(encoding="utf-8").splitlines()
    start = next(i for i, line in enumerate(lines) if line.strip() == "run: |")
    script = "\n".join(line[10:] if line.startswith(" " * 10) else line
                       for line in lines[start + 1:])
    tmp = tempfile.NamedTemporaryFile(
        "w", suffix=".json", delete=False, encoding="utf-8")
    json.dump({"repository": {"id": 1, "full_name": "o/r",
                              "owner": {"id": 2}},
               "inputs": {"number": number}}, tmp)
    tmp.close()
    saved = {k: os.environ.get(k) for k in
             ("GITHUB_REPOSITORY", "GITHUB_EVENT_NAME", "GITHUB_EVENT_PATH")}
    os.environ.update(GITHUB_REPOSITORY="o/r",
                      GITHUB_EVENT_NAME="workflow_dispatch",
                      GITHUB_EVENT_PATH=tmp.name)
    try:
        ns = {"__name__": "pr_open_limit"}
        exec(compile(script, "pr-open-limit.yml", "exec"), ns)
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        os.unlink(tmp.name)
    calls = []
    ns["api"] = lambda path: calls.append(path) or {"number": 10}
    return ns, calls


class RegressionTests(unittest.TestCase):
    def test_plain_number(self):
        ns, calls = load("10")
        ns["candidates"](None)
        self.assertEqual(calls, ["pulls/10"])

    def test_respelled_numbers_rejected(self):
        for number in ("1_0", "+10", " 10", "١٠"):
            ns, calls = load(number)
            with self.assertRaises(ValueError):
                ns["candidates"](None)
            self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
