#!/usr/bin/env python3
"""registry_loss --files must skip every generated catalogue output.

tools/catalogue.py generate() writes docs/QUESTIONS.md beside
docs/PROGRESS.md and docs/COMPONENTS.md, but GENERATED omitted it, so a
merge setting that generated file back to the base was reported as a
lost file change.
"""
import os
import sys
import unittest

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
import registry_loss


class GeneratedOutputs(unittest.TestCase):
    def test_questions_doc_is_generated(self):
        base = {"docs/QUESTIONS.md": "a", "docs/PROGRESS.md": "a",
                "src/x.rs": "a"}
        parent = {path: "b" for path in base}
        self.assertEqual(
            registry_loss.file_loss(base, [parent], dict(base)),
            ["src/x.rs"])

    def test_generated_outputs_outside_catalogue_dir_are_skipped(self):
        generated = ["README.md", "docs/PROGRESS.md", "docs/COMPONENTS.md",
                     "docs/QUESTIONS.md", "docs/assets/research-progress.svg",
                     "research/catalogue/components.json",
                     "research/byte-windows.json",
                     "research/data-windows.json"]
        base = {path: "a" for path in generated}
        parent = {path: "b" for path in generated}
        self.assertEqual(
            registry_loss.file_loss(base, [parent], dict(base)), [])


if __name__ == "__main__":
    unittest.main()
