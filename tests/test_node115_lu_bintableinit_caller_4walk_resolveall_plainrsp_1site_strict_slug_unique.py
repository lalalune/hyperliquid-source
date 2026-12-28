"""Tests for strict-slug-unique in tools/node115_lu_bintableinit_caller_4walk_resolveall_plainrsp_1site.py.

The slug-uniqueness check ran ``git ls-tree HEAD --name-only
research/work-items/`` and tested ``SLUG in out.stdout.split()``,
but ls-tree prints full paths
(``research/work-items/<SLUG>``), so the token test could never
match: the committed-tree half of the check was dead. A failed
git (non-zero exit, empty stdout) and a missing or timed-out
git (swallowed by ``except Exception: pass``) also passed
silently, while a directory whose name merely contained the
slug as a whitespace token false-flagged. Entries are now
parsed exactly (``<mode> <type> <sha>`` + tab + full path),
git failure fails closed, and a case-variant duplicate slug or
a non-tree entry at the packet's own path is flagged. The
packet's own tree entry, present once committed and absent
before, is not a hit (positive controls). Source is checked
by text so module-level setup is not run.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/node115_lu_bintableinit_caller_4walk_resolveall_plainrsp_1site.py'
SLUG = "RE-001-foo"

def old_hit(stdout, returncode=0, exc=False):
    slug_hit = False
    try:
        if exc:
            raise FileNotFoundError("git")
        if SLUG in stdout.split():
            slug_hit = True
    except Exception:
        pass
    return slug_hit

def new_hit(stdout, returncode=0, exc=False):
    slug_hit = False
    try:
        if exc:
            raise FileNotFoundError("git")
        if returncode != 0:
            slug_hit = True
        else:
            _own = "research/work-items/" + SLUG
            _seen_own = 0
            for _line in stdout.splitlines():
                _meta, _tab, _path = _line.partition("\t")
                _fields = _meta.split(" ")
                if not _tab or len(_fields) != 3:
                    slug_hit = True
                    continue
                if _path == _own:
                    _seen_own += 1
                    if _fields[1] != "tree" or _seen_own > 1:
                        slug_hit = True
                elif _path.rpartition("/")[2].casefold() == SLUG.casefold():
                    slug_hit = True
    except Exception:
        slug_hit = True
    return slug_hit

def entry(mode, typ, path):
    return "%s %s %s\t%s\n" % (mode, typ, "0" * 40, path)

class StrictSlugUniqueTest(unittest.TestCase):
    def test_strict_parser_present(self):
        src = TOOL.read_text(encoding="utf-8")
        self.assertNotIn("if SLUG in out.stdout.split():", src)
        self.assertEqual(src.count("out.returncode != 0"), 1)
        self.assertEqual(src.count("casefold() == SLUG.casefold()"), 1)

    def test_canonical_positive_controls(self):
        committed = (entry("040000", "tree", "research/work-items/" + SLUG)
                     + entry("040000", "tree",
                             "research/work-items/RE-002-bar"))
        precommit = entry("040000", "tree", "research/work-items/RE-002-bar")
        self.assertFalse(old_hit("research/work-items/" + SLUG + "\n"
                                 "research/work-items/RE-002-bar\n"))
        self.assertFalse(new_hit(committed))
        self.assertFalse(new_hit(precommit))
        self.assertFalse(new_hit(""))

    def test_dead_check_cases_now_flagged(self):
        # case-variant duplicate slug committed in the tree
        dup = (entry("040000", "tree", "research/work-items/" + SLUG)
               + entry("040000", "tree", "research/work-items/re-001-foo"))
        self.assertFalse(old_hit("research/work-items/" + SLUG + "\n"
                                 "research/work-items/re-001-foo\n"))
        self.assertTrue(new_hit(dup))
        # own path committed as a file, not a tree
        self.assertTrue(new_hit(entry("100644", "blob",
                                      "research/work-items/" + SLUG)))
        # malformed listing line
        self.assertTrue(new_hit("garbage line\n"))

    def test_git_failure_fails_closed(self):
        self.assertFalse(old_hit("", returncode=128))
        self.assertTrue(new_hit("", returncode=128))
        self.assertFalse(old_hit("", exc=True))
        self.assertTrue(new_hit("", exc=True))

    def test_slug_token_in_other_name_not_flagged(self):
        self.assertTrue(old_hit("research/work-items/x RE-001-foo\n"))
        self.assertFalse(new_hit(entry(
            "040000", "tree", "research/work-items/x RE-001-foo")))

if __name__ == "__main__":
    unittest.main()
