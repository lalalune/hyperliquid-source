import collections
import csv
import hashlib
import json
import lzma
import unittest
from pathlib import Path

PKT = Path(__file__).resolve().parents[1] / "research/work-items/RE-009-node115-abci-dispatch-operand-audit"


class AbciDispatchOperandAudit115Test(unittest.TestCase):
    """The stored tables agree with each other. `run.py --check` judges every stored content against the binary again."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.counts = json.loads((PKT / "counts.json").read_text())
        cls.evidence = json.loads(lzma.decompress((PKT / "evidence.json.xz").read_bytes()))
        text = lzma.decompress((PKT / "findings.tsv.xz").read_bytes()).decode()
        cls.rows = list(csv.DictReader(text.splitlines(), delimiter="\t", quoting=csv.QUOTE_NONE))

    def test_manifest(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-node115-abci-dispatch-operand-audit/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'counts.json', 'evidence.json.xz', 'findings.tsv.xz', 'notable.tsv', 'offline.log', 'reuse.tsv', 'run.py'])
        listed = set()
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            listed.add(name)
            self.assertEqual(hashlib.sha256((PKT / name).read_bytes()).hexdigest(), digest, name)
        self.assertEqual(listed, {p.name for p in PKT.iterdir() if p.is_file()} - {"MANIFEST.sha256"})

    def test_counts_follow_from_the_findings(self) -> None:
        fields, windows = collections.Counter(), collections.defaultdict(set)
        for r in self.rows:
            fields[r["component"], r["class"]] += 1
            windows[r["component"], r["class"]].add(r["window"])
        want = {(c, k): (v["fields"], v["windows"]) for c, kinds in self.counts["fields"].items() for k, v in kinds.items()}
        self.assertEqual({k: (n, len(windows[k])) for k, n in fields.items()}, want)

    def test_every_field_of_the_evidence_is_listed(self) -> None:
        stored = [("%#x" % w["start"], "+%d" % f[0], f[3]) for w in self.evidence["windows"] for f in w["fields"]]
        self.assertEqual(stored, [(r["window"], r["field"], r["class"]) for r in self.rows])

    def test_nothing_is_called_equal_without_content(self) -> None:
        for r in self.rows:
            self.assertEqual(r["class"] == "equal" and r["compiled content"] == "-", False, r["window"] + r["field"])


if __name__ == "__main__":
    unittest.main()
