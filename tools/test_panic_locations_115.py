"""Regression test for harness_lines place_at_line handling.

Extracts harness_lines by AST (the module script imports capstone and
the target binary at top level) and runs it against a synthetic
packet whose packet.json lists place_at_line marks in descending
line order, as a packet author may write them.
"""
import ast
import json
import os
import sys
import tempfile


def load_harness_lines(path):
    tree = ast.parse(open(path).read())
    fn = next(n for n in tree.body
              if isinstance(n, ast.FunctionDef) and n.name == "harness_lines")
    ns = {"os": os, "json": json}
    exec(compile(ast.Module(body=[fn], type_ignores=[]), path, "exec"), ns)
    return ns["harness_lines"]


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    harness_lines = load_harness_lines(
        sys.argv[1] if len(sys.argv) > 1
        else os.path.join(here, "panic_locations_115.py"))
    with tempfile.TemporaryDirectory() as pk:
        os.makedirs(os.path.join(pk, "harness"))
        # Mark text also recurs in a trailing comment.
        open(os.path.join(pk, "harness", "src.rs"), "w").write(
            "fn a() {}\nMARK_Bfn b() {}\nMARK_Cfn c() {}\n// MARK_B\n")
        json.dump({"crates": [{
            "path": "l1/src.rs", "source": "src.rs",
            # Descending order: c placed before b in the JSON object.
            "place_at_line": {"MARK_C": 9, "MARK_B": 5},
        }]}, open(os.path.join(pk, "packet.json"), "w"))
        lines = harness_lines(pk, "l1/src.rs")
    assert lines[4] == "fn b() {}", lines
    assert lines[8] == "fn c() {}", lines
    print("PASS place_at_line descending order")


if __name__ == "__main__":
    main()
