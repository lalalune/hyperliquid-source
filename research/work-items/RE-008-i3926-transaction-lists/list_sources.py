"""Locations and private module loader for the original MIT probes."""
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "research/work-items"
PROGRAM = WORK / "RE-008-i3926-clocked-counts"
PACKETS = {
    "keys": WORK / "RE-008-i3926-mempool-event-reports",
    "commit": WORK / "RE-008-i3926-commit-batch-reports",
    "groups": WORK / "RE-008-i3926-block-transaction-report",
}


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module
