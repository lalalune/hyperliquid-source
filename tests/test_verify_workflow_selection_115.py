"""A pull request must run the tests its changes can break.

The pull-request test selection in .github/workflows/verify.yml ran the
changed test files plus the tests that load a changed tool. A changed
helper under tests/ (pinned_tree.py and friends, imported by test files)
matched neither rule, so such a pull request selected no tests at all
and the breakage only surfaced in the full suite on main. The same held
for a test that loads the changed module through another tool or helper
(test_foundation_millis loads elf_index through foundation_millis, and
test_decimal96 loads elf_index and fde_extents through decimal96), and
for a change to the workflow or the Makefile itself, for scripts/setup.sh
or the fresh-clone doc whose tests pin them against the workflow, the
Makefile and each other, for the devcontainer inputs whose test pins the
Dockerfile against .nvmrc, package.json and config/rea.json, for a data file
a tool loads (config/rea.json, the catalogue inputs, the artifacts
manifest, the research/questions records), and for a change under
src/<crate>/, whose source tests
read by path (ROOT / "src" / "info-api" / ...), which matched no
rule at all either.
The lowercase 'tests/test*.py' patterns also missed the any-case test
stems run_tests.py admits (Test_upper.py) and the non-canonical
extensions it refuses (test_a.PY), so neither ran nor was refused on
the pull request.
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class VerifyWorkflowSelection(unittest.TestCase):
    def test_helper_changes_select_importers(self):
        workflow = (ROOT / ".github/workflows/verify.yml").read_text()
        # The caller-selection loop covers test helpers as well as tools,
        # and skips the test files themselves (already selected above).
        self.assertIn("'tools/*.py' 'tests/*.[Pp][Yy]'", workflow)
        self.assertIn("grep -vE '^tests/[Tt][Ee][Ss][Tt]'", workflow)

    def test_transitive_importers_are_followed(self):
        workflow = (ROOT / ".github/workflows/verify.yml").read_text()
        # Importers among tools and helpers join the queue until no new
        # module appears, so indirect callers are selected too; the seen
        # set keeps import cycles from looping forever.
        self.assertIn('while [ -n "$queue" ]; do', workflow)
        self.assertIn("tools/*.py tests/*.[Pp][Yy]", workflow)
        # `echo` joins the lines of the queue with spaces: the check for a seen
        # module looks for spaces, and a missed one loops forever.
        self.assertIn('seen="$seen $(echo $queue)"', workflow)

    def test_workflow_and_makefile_changes_select_their_tests(self):
        workflow = (ROOT / ".github/workflows/verify.yml").read_text()
        self.assertIn(
            "git diff --name-only HEAD^1 HEAD -- "
            ".github/workflows/verify.yml Makefile scripts/setup.sh "
            "docs/REVERSE-ENGINEERING.md",
            workflow,
        )
        self.assertIn(
            "echo tests/test_verify_workflow_selection_115.py >> changed.txt",
            workflow,
        )
        self.assertIn("echo tests/test_run_tests.py >> changed.txt", workflow)
        # The tests that pin setup.sh against this workflow and the
        # Makefile, and the fresh-clone doc against setup.sh, run when any
        # of those files change; a setup-only change selected nothing.
        self.assertIn(
            "echo tests/test_makefile_setup_python_deps.py >> changed.txt",
            workflow,
        )
        self.assertIn(
            "echo tests/test_docs_reverse_engineering_setup.py >> changed.txt",
            workflow,
        )

    def test_devcontainer_inputs_select_their_test(self):
        workflow = (ROOT / ".github/workflows/verify.yml").read_text()
        self.assertIn(
            "git diff --name-only HEAD^1 HEAD -- .devcontainer/Dockerfile "
            ".nvmrc package.json config/rea.json",
            workflow,
        )
        self.assertIn(
            "echo tests/test_devcontainer_node_runtime.py >> changed.txt",
            workflow,
        )

    def test_data_file_changes_seed_the_loading_tool(self):
        workflow = (ROOT / ".github/workflows/verify.yml").read_text()
        # Each data file seeds the importer queue with the tool that
        # loads it, so that tool's tests run on a data-only change.
        for data, tool in [
            ("config/rea.json", "tools/rea.py"),
            (
                "research/components.json research/progress.json",
                "tools/catalogue.py",
            ),
            ("provenance/artifacts.json", "tools/artifacts.py"),
            ("'research/questions/*.json'", "tools/question_registry.py"),
        ]:
            self.assertIn(
                f"git diff --name-only HEAD^1 HEAD -- {data}", workflow
            )
            self.assertIn(tool, workflow)

    def test_src_crate_changes_select_tests_naming_the_crate(self):
        workflow = (ROOT / ".github/workflows/verify.yml").read_text()
        # Each changed crate under src/ selects the tests that name it
        # under src/ (a "src/<crate>/..." path or ROOT / "src" /
        # "<crate>"), and helpers naming it seed the importer queue.
        self.assertIn(
            "for crate in $(git diff --name-only --no-renames "
            "HEAD^1 HEAD -- 'src/*/*' | cut -d/ -f2 | sort -u); do",
            workflow,
        )
        self.assertIn(
            'grep -lE "src/$crate/|[\\"\']src[\\"\'] */ *[\\"\']$crate[\\"\']" '
            "tests/test*.py >> changed.txt",
            workflow,
        )
        self.assertIn(
            'helpers=$(grep -lE "src/$crate/|[\\"\']src[\\"\'] */ '
            '*[\\"\']$crate[\\"\']" tests/*.py',
            workflow,
        )

    def test_any_case_test_spellings_are_selected(self):
        workflow = (ROOT / ".github/workflows/verify.yml").read_text()
        # run_tests.py admits Test_upper.py / TEST_caps.py and refuses
        # test_a.PY; selection must name both spellings so the first
        # runs on the pull request and the second is refused there,
        # not only in the full suite on main.
        self.assertIn("'tests/[Tt][Ee][Ss][Tt]*.[Pp][Yy]'", workflow)
        self.assertIn("tests/[Tt][Ee][Ss][Tt]*.[Pp][Yy] >> changed.txt", workflow)
        self.assertNotIn("tests/test*.py", workflow)

    def test_helpers_exist_to_be_selected(self):
        helpers = [
            path
            for path in (ROOT / "tests").glob("*.py")
            if not path.name.startswith("test")
        ]
        self.assertTrue(helpers)


if __name__ == "__main__":
    unittest.main()
