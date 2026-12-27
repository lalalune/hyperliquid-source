"""next()-without-default lookup tests for node115-lu-bintableinit-caller-walk-rsp-locksub-rsikey-4sites.

Bare `next(x for x in xs if cond)` lookups raised an empty
StopIteration when the required entry was absent from the evidence
(and, inside a generator, PEP 479 turned that into a misleading
RuntimeError). The tool now routes every eligible lookup through
`_next_required(iterator, description)`, which raises ValueError
naming what was being looked up. Positive controls: a present entry
is returned exactly as before.
"""
import ast, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "node115_lu_bintableinit_caller_walk_rsp_locksub_rsikey_4sites.py"


def load_helper():
    tree = ast.parse(TOOL.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == "_next_required":
            mod = ast.Module(body=[node], type_ignores=[])
            ns = {}
            exec(compile(mod, str(TOOL), "exec"), ns)
            return ns["_next_required"]
    raise AssertionError("_next_required helper not found in tool")


def catches_stopiteration(handler):
    t = handler.type
    if t is None:
        return True
    names = []
    if isinstance(t, ast.Name):
        names = [t.id]
    elif isinstance(t, ast.Tuple):
        names = [e.id for e in t.elts if isinstance(e, ast.Name)]
    return any(n in ("StopIteration", "Exception", "BaseException")
               for n in names)


def bare_lookups(node, guarded=False):
    found = []
    if isinstance(node, ast.Try):
        inner = guarded or any(catches_stopiteration(h)
                               for h in node.handlers)
        for child in node.body:
            found += bare_lookups(child, inner)
        for child in node.handlers + node.orelse + node.finalbody:
            found += bare_lookups(child, guarded)
        return found
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) \
            and node.func.id == "next" and len(node.args) == 1 \
            and not node.keywords and not guarded:
        arg = node.args[0]
        if isinstance(arg, ast.GeneratorExp) and any(
                g.ifs for g in arg.generators):
            found.append(node.lineno)
    for child in ast.iter_child_nodes(node):
        found += bare_lookups(child, guarded)
    return found


class NextRequiredTests(unittest.TestCase):
    def test_no_bare_next_lookup_remains(self):
        tree = ast.parse(TOOL.read_text(encoding="utf-8"))
        self.assertEqual(bare_lookups(tree), [])

    def test_missing_entry_raises_descriptive_value_error(self):
        helper = load_helper()
        rows = [{"name": ".data"}, {"name": ".bss"}]
        with self.assertRaises(ValueError) as ctx:
            helper((r for r in rows if r["name"] == ".text"),
                   'r matching r["name"] == ".text"')
        self.assertIn(".text", str(ctx.exception))
        self.assertNotIsInstance(ctx.exception, StopIteration)

    def test_missing_entry_inside_generator_is_not_runtime_error(self):
        helper = load_helper()

        def gen():
            yield helper((r for r in [] if r), "r matching r")

        with self.assertRaises(ValueError):
            list(gen())

    def test_present_entry_positive_control_unchanged(self):
        helper = load_helper()
        rows = [{"name": ".data"}, {"name": ".text", "size": 42}]
        found = helper((r for r in rows if r["name"] == ".text"),
                       'r matching r["name"] == ".text"')
        self.assertEqual(found, {"name": ".text", "size": 42})
        self.assertEqual(
            found,
            next(r for r in rows if r["name"] == ".text"))


if __name__ == "__main__":
    unittest.main()
