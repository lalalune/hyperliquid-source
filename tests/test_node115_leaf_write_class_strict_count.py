import hashlib
import importlib.util
import json
import pathlib
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "node115_leaf_write_class.py"
PACKET = (ROOT / "research" / "work-items"
          / "RE-001-node115-lu-leaf-write-class")


def load_tool():
    spec = importlib.util.spec_from_file_location(
        "leaf_write_class", TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class StrictCountTest(unittest.TestCase):
    def setUp(self):
        self.tool = load_tool()
        self.records = json.loads((PACKET / "records.json").read_text())
        self.exhibits = self.records["exhibits"]

    def count_text(self, text):
        with tempfile.NamedTemporaryFile(
                "w", suffix=".txt", delete=False) as f:
            f.write(text)
            path = f.name
        try:
            return self.tool.strict_count(path)
        finally:
            pathlib.Path(path).unlink()

    def text(self, name):
        return (PACKET / (name + ".objdump.txt")).read_text()

    def test_exhibits_order_and_totals(self):
        self.assertEqual(
            [e["name"] for e in self.exhibits],
            ["arenas_create_head", "tcache_create_head",
             "tcache_destroy", "hooks_install_head", "hooks_remove",
             "log_start", "log_stop", "prof_active_head",
             "tls_dispatch", "tls_install", "completion",
             "profbyte_clear", "profbyte_set", "profbyte_latch"])
        self.assertEqual(
            [(leaf["leaf"], leaf["class"])
             for leaf in self.records["census"]
             ["leaves_classified_here"]],
            [("arenas.create", "write"), ("tcache.create", "write"),
             ("tcache.destroy", "write"),
             ("experimental.hooks.install", "write"),
             ("experimental.hooks.remove", "write"),
             ("prof.log_start", "write"), ("prof.log_stop", "write"),
             ("thread.prof.active", "read/write")])
        self.assertEqual(self.records["exhibit_totals"],
                         {"bytes": 1361, "strict": 365})
        for e in self.exhibits:
            start, end = (int(x, 16) for x in e["range"])
            self.assertEqual(
                len((PACKET / (e["name"] + ".hex")).read_bytes()),
                end - start, e["name"])

    def test_strict_counts_and_call_census(self):
        expected = [43, 52, 20, 34, 23, 24, 14, 48, 21, 18, 33, 3,
                    3, 29]
        expected_calls = [2, 2, 1, 1, 1, 1, 1, 1, 0, 2, 4, 0, 0, 0]
        total = 0
        for e, want, want_calls in zip(
                self.exhibits, expected, expected_calls):
            self.assertEqual(e["strict"], want, e["name"])
            count = self.tool.strict_count(
                str(PACKET / (e["name"] + ".objdump.txt")))
            self.assertEqual(count, want, e["name"])
            calls = [line for line in self.text(e["name"]).splitlines()
                     if self.tool.STRICT_PAT.match(line)
                     and line.split("\t")[-1].split()
                     and line.split("\t")[-1].split()[0] == "call"]
            self.assertEqual(len(calls), want_calls, e["name"])
            total += count
        self.assertEqual(total, 365)

    def test_first_exhibit_first_and_last_lines(self):
        lines = self.text("arenas_create_head").splitlines()
        strict = [line for line in lines
                  if self.tool.STRICT_PAT.match(line)]
        self.assertEqual(len(strict), 43)
        self.assertEqual(
            strict[0], " 63a5950:\tf3 0f 1e fa          \tendbr64")
        self.assertEqual(
            strict[-1],
            " 63a5a01:\t89 44 24 0c          \tmov    %eax,0xc(%rsp)")

    def test_manifest_entries_and_digests(self):
        entries = []
        for line in (PACKET / "MANIFEST.sha256").read_text(
                ).splitlines():
            digest, rel = line.split(None, 1)
            entries.append((digest, rel.strip()))
        self.assertEqual(len(entries), 34)
        self.assertIn("../../../tools/node115_leaf_write_class.py",
                      [rel for _, rel in entries])
        for digest, rel in entries:
            path = (PACKET / rel).resolve()
            self.assertEqual(
                hashlib.sha256(path.read_bytes()).hexdigest(), digest,
                rel)

    def test_records_census(self):
        census = self.records["census"]
        self.assertEqual(
            len(census["leaves_classified_before"])
            + len(census["leaves_classified_here"])
            + census["leaves_remaining_unclassified"], 204)
        self.assertEqual(
            (len(census["leaves_classified_before"]),
             len(census["leaves_classified_here"]),
             census["leaves_remaining_unclassified"]), (6, 8, 190))
        self.assertEqual(
            (len(census["tls_slow_callers"]["E8"]),
             len(census["tls_slow_callers"]["E9"])), (145, 1))
        self.assertEqual(
            (len(census["completion_callers"]["E8"]),
             len(census["completion_callers"]["E9"])), (5, 1))
        profbyte = census["profbyte_0x6713606"]
        self.assertEqual(
            (profbyte["total_sites"], profbyte["reads"],
             len(profbyte["writes"])), (76, 73, 3))
        self.assertEqual(
            sorted(census["leaf_handler_direct_entries"]),
            ["arenas.create", "experimental.hooks.install",
             "experimental.hooks.remove", "prof.log_start",
             "prof.log_stop", "tcache.create", "tcache.destroy",
             "thread.prof.active"])

    def test_banner_and_continuation_lines_allowed(self):
        text = ("\nartifacts/node/115/hl-node:     file format "
                "elf64-x86-64\n\n\nDisassembly of section .text:\n\n"
                "00000000063a5950 <symbol>:\n"
                " 63a5950:\tf3 0f 1e fa          \tendbr64\n"
                " 63a5954:\t00 00 \n"
                " 63a5956:\t41 56                \tpush   %r14\n")
        self.assertEqual(self.count_text(text), 2)
        for e in self.exhibits:
            self.assertEqual(
                self.count_text(self.text(e["name"])), e["strict"],
                e["name"])

    def test_malformed_and_reordered_lines_refused(self):
        base = self.text("arenas_create_head")
        self.assertEqual(self.count_text(base), 43)
        malformed = [
            " 63a5a05:\tE8 00 00 00 00\tcall   63f17b0",
            " 63a5a05:\tzz zz\tcall   63f17b0",
            " 63a5a05: e8 00 00 00 00 call 63f17b0",
            " 63a5a05:\tcall   63f17b0",
            " 63A5A05:\te8 00 00 00 00\tcall   63f17b0",
        ]
        for line in malformed:
            with self.assertRaises(ValueError, msg=line):
                self.count_text(base + line + "\n")
        lines = base.splitlines()
        strict_idx = [i for i, line in enumerate(lines)
                      if self.tool.STRICT_PAT.match(line)]
        duplicated = lines[:]
        duplicated.insert(strict_idx[0] + 1, lines[strict_idx[0]])
        with self.assertRaises(ValueError):
            self.count_text("\n".join(duplicated) + "\n")
        shuffled = lines[:]
        i, j = strict_idx[0], strict_idx[1]
        shuffled[i], shuffled[j] = shuffled[j], shuffled[i]
        with self.assertRaises(ValueError):
            self.count_text("\n".join(shuffled) + "\n")


if __name__ == "__main__":
    unittest.main()
