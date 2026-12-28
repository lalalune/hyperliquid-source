"""Tests for the strict-get-empty consolidation in tools/vaults_registry_i3925.py.

Evidence collection fields were read with ``rec.get("key", [])`` /
``rec.get("key", {})``, so a record missing the field was silently
treated as an empty collection and iteration / census / absence
checks over it passed on an incomplete corpus. Those reads are now
subscript access (fail closed with KeyError). The tool source is
checked by AST with the same audit used to select the sites (fields
the tool itself treats as optional are left alone), without executing
the tool's module-level setup; behaviour controls use the same
collection shape.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/vaults_registry_i3925.py'

import ast

REJECT_RECV = ("environ", "headers", "kwargs", "options", "config",
               "settings", "metadata", "cache", "defaults")
REJECT_KEYS = {"metadata", "options", "config", "settings", "extra",
               "extras", "notes", "annotations"}
BROAD_EXC = {"Exception", "BaseException", "KeyError"}


def _is_get_empty(node):
    return isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
        and node.func.attr == "get" and len(node.args) == 2 and not node.keywords \
        and isinstance(node.args[0], ast.Constant) \
        and isinstance(node.args[0].value, str) \
        and ((isinstance(node.args[1], ast.List) and not node.args[1].elts)
             or (isinstance(node.args[1], ast.Dict) and not node.args[1].keys))


def eligible_sites(src):
    tree = ast.parse(src)
    parent = {}
    for n in ast.walk(tree):
        for c in ast.iter_child_nodes(n):
            parent[c] = n
    # variables iterated somewhere (for assign-then-iterate shape)
    iterated_vars = set()
    for n in ast.walk(tree):
        iters = []
        if isinstance(n, (ast.For, ast.AsyncFor)):
            iters = [n.iter]
        elif isinstance(n, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            iters = [g.iter for g in n.generators]
        for it in iters:
            if isinstance(it, ast.Name):
                iterated_vars.add(it.id)
    # Keys the tool itself treats as optional: listed in an OPTIONAL*
    # constant, or read elsewhere via .get(key) with no/None default
    # (truthiness probe). Converting those would break valid records
    # that legitimately omit the field.
    optional_keys = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Assign) and isinstance(n.value, (ast.Set, ast.List, ast.Tuple)):
            names = [t.id for t in n.targets if isinstance(t, ast.Name)]
            if any("OPTIONAL" in nm for nm in names):
                optional_keys |= {e.value for e in n.value.elts
                                  if isinstance(e, ast.Constant)
                                  and isinstance(e.value, str)}
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) \
                and n.func.attr == "get" and n.args \
                and isinstance(n.args[0], ast.Constant) \
                and isinstance(n.args[0].value, str) \
                and (len(n.args) == 1 or (len(n.args) == 2
                     and isinstance(n.args[1], ast.Constant)
                     and n.args[1].value is None)):
            optional_keys.add(n.args[0].value)
    out, rejected = [], []
    for node in ast.walk(tree):
        if not _is_get_empty(node):
            continue
        key = node.args[0].value
        recv_seg = ast.get_source_segment(src, node.func.value) or ""
        seg = (ast.get_source_segment(src, node) or "")[:160].replace("\n", " ")
        def reject(why):
            rejected.append({"line": node.lineno, "why": why, "seg": seg})
        if key in REJECT_KEYS:
            reject(f"optional-ish key {key}"); continue
        if key in optional_keys:
            reject(f"key {key} treated optional elsewhere in tool"); continue
        if recv_seg == "schema" and key in ("required", "properties"):
            reject("JSON-schema optional field"); continue
        if any(w in recv_seg for w in REJECT_RECV):
            reject(f"config-like receiver {recv_seg[:40]}"); continue
        if isinstance(node.func.value, (ast.Dict, ast.List)):
            reject("literal receiver"); continue
        # ancestors: broad except, key-presence guard, function name
        cur, broad, guarded, func_name = node, False, False, ""
        while cur in parent:
            cur = parent[cur]
            if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef)) and not func_name:
                func_name = cur.name
            if isinstance(cur, ast.Try):
                for h in cur.handlers:
                    names = set()
                    if isinstance(h.type, ast.Name):
                        names = {h.type.id}
                    elif isinstance(h.type, ast.Tuple):
                        names = {e.id for e in h.type.elts if isinstance(e, ast.Name)}
                    elif h.type is None:
                        names = {"BaseException"}
                    if names & BROAD_EXC:
                        broad = True
            if isinstance(cur, ast.If):
                tseg = ast.get_source_segment(src, cur.test) or ""
                if (f'"{key}" in' in tseg or f"'{key}' in" in tseg) and recv_seg in tseg:
                    guarded = True
        if broad:
            reject("inside broad except"); continue
        if guarded:
            reject("guarded by key-presence check"); continue
        if any(w in func_name for w in ("probe", "optional", "fallback")):
            reject(f"probe-like function {func_name}"); continue
        # vacuous-pass shape?
        p = parent.get(node)
        anchor, shape = False, type(p).__name__
        if isinstance(p, (ast.For, ast.AsyncFor)) and p.iter is node:
            anchor, shape = True, "for-iter"
        elif isinstance(p, ast.comprehension) and p.iter is node:
            anchor, shape = True, "comp-iter"
        elif isinstance(p, ast.Call) and isinstance(p.func, ast.Name) \
                and p.func.id in ("set", "frozenset", "list", "tuple",
                                  "sorted", "sum", "all", "any"):
            anchor, shape = True, p.func.id + "()"
        elif isinstance(p, ast.Compare) and any(
                isinstance(op, ast.NotIn) for op in p.ops) \
                and node in p.comparators:
            anchor, shape = True, "not-in"
        elif isinstance(p, (ast.If, ast.While, ast.IfExp)) and p.test is node:
            anchor, shape = True, "truthiness-guard"
        elif isinstance(p, ast.Attribute) and p.attr in ("append", "extend"):
            anchor, shape = True, "append-to-default"
        elif isinstance(p, ast.BinOp) and isinstance(p.op, ast.Add):
            anchor, shape = True, "list-concat"
        elif isinstance(p, ast.Subscript) and isinstance(p.slice, ast.Slice):
            anchor, shape = True, "slice-copy"
        elif isinstance(p, (ast.Assign, ast.AnnAssign)):
            targets = p.targets if isinstance(p, ast.Assign) else [p.target]
            names = [t.id for t in targets if isinstance(t, ast.Name)]
            if any(nm in iterated_vars for nm in names):
                anchor, shape = True, "assign-then-iterate"
        assigned = ""
        if isinstance(p, (ast.Assign, ast.AnnAssign)):
            targets = p.targets if isinstance(p, ast.Assign) else [p.target]
            names = [t.id for t in targets if isinstance(t, ast.Name)]
            assigned = names[0] if names else ""
        out.append({"line": node.lineno, "col": node.col_offset,
                    "end_line": node.end_lineno, "end_col": node.end_col_offset,
                    "key": key, "recv": recv_seg[:80], "assigned": assigned,
                    "default": "[]" if isinstance(node.args[1], ast.List) else "{}",
                    "anchor": anchor, "shape": shape, "seg": seg})
    anchors = [s for s in out if s["anchor"] and s["default"] == "[]"]
    if not anchors:
        for s in out:
            rejected.append({"line": s["line"],
                             "why": "no vacuous-pass anchor in tool",
                             "seg": s["seg"]})
        return [], rejected
    # Keep anchors plus companions tied to an anchor: same receiver+key,
    # a site whose assigned variable is an anchor's receiver (chain
    # prerequisite, e.g. survey = rec.get("survey", {}) feeding
    # survey.get("candidates", [])), or a site nested inside / wrapping
    # an anchor (chained .get(...).get(...)). Unrelated get-empty sites
    # in the same tool may be genuinely optional fields; leave them.
    def contains(outer, inner):
        return (outer["line"], outer["col"]) <= (inner["line"], inner["col"]) \
            and (inner["end_line"], inner["end_col"]) <= \
            (outer["end_line"], outer["end_col"])
    kept = []
    for s in out:
        if s["anchor"]:
            kept.append(s); continue
        tied = any(
            (s["recv"] == a["recv"] and s["key"] == a["key"])
            or (s["assigned"] and (a["recv"] == s["assigned"]
                                   or a["recv"].startswith(s["assigned"] + "[")
                                   or a["recv"].startswith(s["assigned"] + ".")))
            or contains(s, a) or contains(a, s)
            for a in anchors)
        if tied:
            kept.append(s)
        else:
            rejected.append({"line": s["line"],
                             "why": "get-empty not tied to anchor (may be optional)",
                             "seg": s["seg"]})
    return kept, rejected


def transform(src, sites):
    data = src.encode()
    starts = [0]
    for i, b in enumerate(data):
        if b == 0x0A:
            starts.append(i + 1)
    def off(line, col):
        return starts[line - 1] + col
    tree = ast.parse(src)
    site_spans = {(s["line"], s["col"], s["end_line"], s["end_col"])
                  for s in sites}
    nodes = [n for n in ast.walk(tree) if _is_get_empty(n)
             and (n.lineno, n.col_offset, n.end_lineno, n.end_col_offset)
             in site_spans]
    assert len(nodes) == len(sites), (len(nodes), len(sites))

    def span(n):
        return off(n.lineno, n.col_offset), off(n.end_lineno, n.end_col_offset)

    def render(node):
        # replacement text for an eligible get-empty node, with any
        # eligible sites inside its receiver rendered recursively
        # (chained rec.get("a", {}).get("b", []) -> (rec)["a"]["b"])
        recv = node.func.value
        a, z = span(recv)
        inner = [n for n in nodes if n is not node
                 and a <= span(n)[0] and span(n)[1] <= z]
        # outermost inner sites only; render() handles their nesting
        inner = [n for n in inner if not any(
            m is not n and span(m)[0] <= span(n)[0] and span(n)[1] <= span(m)[1]
            for m in inner)]
        text = src.encode()[a:z]
        for n in sorted(inner, key=lambda x: span(x)[0], reverse=True):
            na, nz = span(n)
            text = text[:na - a] + render(n).encode() + text[nz - a:]
        key = ast.get_source_segment(src, node.args[0])
        return f"({text.decode()})[{key}]"

    # apply outermost sites only
    outer = [n for n in nodes if not any(
        m is not n and span(m)[0] <= span(n)[0] and span(n)[1] <= span(m)[1]
        for m in nodes)]
    for node in sorted(outer, key=lambda x: span(x)[0], reverse=True):
        a, z = span(node)
        data = data[:a] + render(node).encode() + data[z:]
    out = data.decode()
    compile(out, "<transformed>", "exec")
    remaining, _ = eligible_sites(out)
    assert remaining == [], remaining[:3]
    return out


class StrictGetEmptyTest(unittest.TestCase):
    def test_no_eligible_get_empty_remains(self):
        src = TOOL.read_text(encoding="utf-8")
        sites, _rejected = eligible_sites(src)
        self.assertEqual(sites, [])

    def collect(self, records):
        collected = []
        for record in records:
            for entry in record["entries"]:
                collected.append(entry)
        return collected

    def test_positive_controls_good_records_collected(self):
        self.assertEqual(
            self.collect([{"entries": [1, 2]}, {"entries": [3]},
                          {"entries": []}]),
            [1, 2, 3])
        self.assertEqual(self.collect([]), [])

    def test_missing_field_refused_not_treated_as_empty(self):
        # Under the old .get("entries", []) shape this malformed
        # record contributed no entries and the scan passed on the
        # remaining corpus alone.
        with self.assertRaises(KeyError):
            self.collect([{"entries": [1]}, {"bogus": True}])


if __name__ == "__main__":
    unittest.main()
