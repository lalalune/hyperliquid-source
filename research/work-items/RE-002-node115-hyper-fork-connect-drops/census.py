"""Adapter for tools/register_census_delta.py; the comparison is in the packet named by "matcher"."""
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
CONF = json.loads((HERE / "packet.json").read_text())
WINDOW_PREFIX = CONF["window_prefix"]
_spec = importlib.util.spec_from_file_location("hfcd_match", HERE / CONF["matcher"])
match = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(match)


def build_delta(records, bodies_sha, census_sha):
    return match.build_delta(CONF, HERE.relative_to(match.ROOT).as_posix(), records, bodies_sha, census_sha)
