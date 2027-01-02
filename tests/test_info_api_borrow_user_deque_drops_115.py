"""Target-grounded comparator and corruption controls; no captured execution."""
import importlib.util
import json
from pathlib import Path

PATH=Path(__file__).resolve().parents[1]/'research/work-items/RE-015-i3921-borrow-user-deque-drops-115/verify.py'
spec=importlib.util.spec_from_file_location('borrow_drops',PATH)
v=importlib.util.module_from_spec(spec);spec.loader.exec_module(v)

def test_target_and_corruption_controls():
    n=v.h.Node()
    d=json.loads((PATH.parent/'records.json').read_text(encoding='utf-8'))
    body=(PATH.parent/'bodies.bin').read_bytes()
    v.check(d,body,n)
    v.controls(d,body,n)
