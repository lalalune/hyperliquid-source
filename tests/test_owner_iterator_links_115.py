"""The two owner chains must retain their own cleanup symbols, even for identical code."""
from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import unittest


PACKET = (Path(__file__).resolve().parents[1] / "research" / "work-items"
          / "RE-002-i11390-owner-iterator-links")
spec = spec_from_file_location("iterator_links", PACKET / "verify.py")
links = module_from_spec(spec)
spec.loader.exec_module(links)


class OwnerLinksTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.chains = json.loads((PACKET / "compiler.json").read_bytes())

    def test_each_destination(self):
        # Derive the expected edge set from the records, independently of LINKS.
        for n in (0, 4):
            chain = self.chains[str(n)]
            links.check_links(chain, n)
            peer = self.chains[str(4 - n)]
            indices = {entry["symbol"]: i for i, entry in enumerate(chain)}
            edges = set()
            for i, row in enumerate(chain):
                for j, (_, _, _, symbol) in enumerate(row["fields"]):
                    target = indices.get(symbol.removeprefix(".text."))
                    if target is None:
                        continue
                    edges.add((i, j, target))
                    with self.subTest(n=n, caller=i, field=j):
                        other = peer[i]["fields"][j][3]
                        self.assertNotEqual(other, symbol)
                        changed = deepcopy(chain)
                        changed[i]["fields"][j][3] = other
                        with self.assertRaisesRegex(ValueError, "^local callee$"):
                            links.check_links(changed, n)
            self.assertEqual(len(edges), 13)
            self.assertEqual(set(links.LINKS), edges)

    def test_same_bytes_different_instance(self):
        thin, wide = self.chains["0"], self.chains["4"]
        self.assertEqual(thin[3]["code"], wide[3]["code"])
        # Preserve both calls to the owner. Change only its parent edge.
        changed = deepcopy(thin)
        changed[1]["fields"][1][3] = wide[3]["symbol"]
        with self.assertRaisesRegex(ValueError, "^local callee$"):
            links.check_links(changed, 0)

    def test_changed_thin_lto_suffix(self):
        for n in (0, 4):
            for caller, field in ((0, 2), (1, 1)):
                changed = deepcopy(self.chains[str(n)])
                edge = changed[caller]["fields"][field]
                edge[3] += "0" if ".llvm." in edge[3] else ".llvm.1234"
                with self.assertRaisesRegex(ValueError, "^local callee$"):
                    links.check_links(changed, n)
