import importlib.util
import struct
import sys
import types
from pathlib import Path

for _stub in ("node115_prior_corpus", "fde_extents"):
    sys.modules.setdefault(_stub, types.ModuleType(_stub))
sys.modules["fde_extents"].eh_frame_records = lambda *a, **k: []

_TOOL = Path(__file__).resolve().parents[1] / "tools" / "node115_lu_opt_leaves_bin_cleanup.py"
_spec = importlib.util.spec_from_file_location("node115_lu_opt_leaves_bin_cleanup", _TOOL)
mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mod)


def _collect(obj):
    out = []
    mod.collect_ranges(obj, out)
    return out


def test_cited_only_not_claimed():
    # Docstring: never descends into cited-only metadata subtrees.
    assert _collect({"cited_only_not_claimed": [{"range": ["0x1000", "0x2000"]}]}) == []
    assert _collect({"cited_only_not_claimed": {"exhibits": [{"range": ["0x1000", "0x2000"]}]}}) == []
    assert _collect({"cited_not_claimed": {"exhibits": [{"range": ["0x1000", "0x2000"]}]}}) == []
    assert _collect({"exhibits": [{"range": ["0x1000", "0x2000"]}]}) == [(4096, 8192)]
