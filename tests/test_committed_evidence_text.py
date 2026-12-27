"""Committed evidence stays plain: no JSON file repeats a key or holds NaN or Infinity, and no text file breaks a line other than by LF or CRLF.

The scripts under tools/ read evidence with json.loads and str.splitlines(). json.loads keeps the last of two equal keys and accepts NaN;
splitlines() also splits at a lone CR, a form feed, a file separator, NEL and U+2028. A file like that would be read differently from how a
reviewer sees it. This test refuses such files for all scripts at once.
"""
import collections
import json
import os
import re
import subprocess
import unittest
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FOLDERS = ("research", "provenance", "docs", "src", "tests", "tools", "config")
JSON = (".json", ".jsonl")
TEXT = (".txt", ".tsv", ".csv", ".log", ".md", ".s", ".asm", ".objdump", ".dis", ".sha256")
BREAK = re.compile(rb"\r(?!\n)|[\x0b\x0c\x1c-\x1e]|\xc2\x85|\xe2\x80[\xa8\xa9]")
KNOWN = {
    "research/work-items/RE-006-oi-cap-at-cap-test-115/evidence.json": "Infinity",  # an open-interest cap that is not set
    "research/work-items/RE-008-proposer-selection-115/validation/integration/packet-replay-8fd8.json": "not JSON",  # a saved traceback
    "research/work-items/RE-012-i3927-node-runtime-ownership-terminal-unwind/raw.txt": "line break",  # strings of the node as they are
}


def pairs(items):
    if len({key for key, _ in items}) != len(items):
        raise ValueError("repeated key")
    return dict(items)


def constant(name):
    raise ValueError(name)


def fault(data, suffix):
    """What is wrong with one file's bytes, or None."""
    if suffix in TEXT:
        return "line break" if BREAK.search(data) else None
    for part in data.split(b"\n") if suffix == ".jsonl" else [data]:
        try:
            if part.strip():
                json.loads(part, object_pairs_hook=pairs, parse_constant=constant)
        except json.JSONDecodeError:
            return "not JSON"
        except ValueError as error:
            return str(error)
    return None


def examine(name):
    return name, fault((ROOT / name).read_bytes(), Path(name).suffix)


class CommittedEvidenceText(unittest.TestCase):
    def test_committed_files(self):
        query = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z", "--", *FOLDERS], capture_output=True)
        if query.returncode:
            self.skipTest("not a git checkout")
        # Vendored crates are other people's files, not evidence.
        names = [n for n in map(os.fsdecode, query.stdout.split(b"\0"))
                 if Path(n).suffix in JSON + TEXT and "vendor" not in Path(n).parts and (ROOT / n).is_file()]
        self.assertGreater(len(names), 100000)
        with ProcessPoolExecutor(4) as pool:
            found = {name: why for name, why in pool.map(examine, names, chunksize=64) if why}
        self.assertEqual(found, KNOWN)

    def test_controls(self):
        for data, suffix, why in ((b'{"a": 1, "a": 2}', ".json", "repeated key"), (b'[{"b": {"a": 1, "a": 1}}]', ".json", "repeated key"),
                                  (b'{"a": NaN}', ".json", "NaN"), (b'{"a": -Infinity}', ".json", "-Infinity"), (b"{", ".json", "not JSON"),
                                  (b'{"a": 1}\n{"a": 1, "a": 1}\n', ".jsonl", "repeated key"), (b'{"a": 1, "b": 1}\n\n[]\n', ".jsonl", None),
                                  (b"a\nb\r\nc\t\n", ".txt", None), ("caf\u00e9 \u2026\n".encode(), ".tsv", None)):
            self.assertEqual(fault(data, suffix), why, data)
        # Every character other than LF at which str.splitlines() splits is refused in a text file.
        ends = [chr(c) for c in range(0x110000) if not 0xD800 <= c < 0xE000 and len(f"a{chr(c)}b".splitlines()) == 2]
        self.assertEqual(collections.Counter(fault(f"a{c}b".encode(), ".txt") for c in ends if c != "\n"), {"line break": len(ends) - 1})


if __name__ == "__main__":
    unittest.main()
