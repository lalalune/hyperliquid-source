"""Regression: RecordVector capacity must stay in [size, MAX_SIZE]."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from record_pushback_115 import MAX_SIZE, RecordVector

def refused(vec):
    before = (len(vec.items), vec.capacity)
    try:
        vec.push_back("k", 1, 2)
    except ValueError:
        assert (len(vec.items), vec.capacity) == before
        return
    raise AssertionError("impossible capacity accepted")

# Past the native maximum: growth can never publish this buffer.
vec = RecordVector(); vec.capacity = MAX_SIZE + 1; refused(vec)
# Below the current size: end already past end-of-storage.
vec = RecordVector(); vec.push_back("a", 1, 2); vec.push_back("b", 3, 4)
vec.capacity = 1; refused(vec)
# Valid arms unchanged: spare capacity fast, full growth, cap == size.
vec = RecordVector(); assert vec.push_back("a", 1, 2) == "growth"
assert vec.push_back("b", 3, 4) == "growth" and vec.capacity == 2
vec.capacity = 4; assert vec.push_back("c", 5, 6) == "fast"
print("all checks passed")
