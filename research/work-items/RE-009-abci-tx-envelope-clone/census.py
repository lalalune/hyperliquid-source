"""Window rows for tools/register_census_delta.py; the comparison itself is compare.py."""
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
WINDOW_PREFIX = 'node115-abci-txenv-'
spec = importlib.util.spec_from_file_location('packet_compare', HERE.parent / 'RE-009-abci-tx-envelope-clone/compare.py')
compare = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compare)


def build_delta(records, bodies_sha, census_sha):
    return compare.build_delta(HERE, WINDOW_PREFIX, records, bodies_sha, census_sha)
