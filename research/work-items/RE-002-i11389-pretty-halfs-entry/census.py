"""RE-002 (11389): serde_json pretty SerializeMap::serialize_entry whose value is a two-element array.

Same comparison and options as the pair-store collect_seq census (RE-002-i3929-pair-store-json-seq), with the
RE-006 order-book harness plus two order-book structs that hold halfs: [Levels; 2]:
--generate DEPS, --verify, --verify --rebuild.
"""
import importlib.util
from pathlib import Path
import re

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    'psj_census_for_halfs', HERE.parent / 'RE-002-i3929-pair-store-json-seq/census.py')
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)

WINDOW_PREFIX = 'node115-i11389-halfs-'
PACKET_REL = HERE.relative_to(census.ROOT).as_posix()
census.HERE = HERE
census.PACKET_REL = PACKET_REL
census.WINDOW_PREFIX = WINDOW_PREFIX
census.CRATES = ['orderbook_serde_types']
census.SEQ = re.compile(r'^_ZN10serde_core3ser12SerializeMap15serialize_entry17h[0-9a-f]{16}E')
_elf_functions = census.functions
census.functions = lambda obj: _elf_functions(obj) if obj[:4] == b'\x7fELF' else []


def describe(record):
    """Name the value type from the out-of-line value writer that the #115 body calls."""
    rows = [c for c in record['calls'] if len(c['sites']) == 2]
    if rows:
        assert len(rows) == 1, record['id']
        row = rows[0]
        if 'levels..Levels' in row['callee'] and row['body'].startswith('equal'):
            return ('serde_json PrettyFormatter, &str key, value [Levels; 2]; '
                    'element writer Levels::serialize at %#x' % row['destination'])
        return ('serde_json PrettyFormatter, &str key, value [T; 2] with T a 0x20-byte struct written by %#x '
                '(not Levels; T not established)' % row['destination'])
    rows = [c for c in record['calls'] if 'collect_map' in c['callee']]
    assert len(rows) == 1, record['id']
    return ('serde_json CompactFormatter, &str key, value a map written by collect_map at %#x '
            '(map type not established)' % rows[0]['destination'])


def build_delta(records, bodies_sha, census_sha):
    delta = BASE_DELTA(records, bodies_sha, census_sha)
    for w, r in zip(delta['windows'], records):
        w['label'] = 'serde_core 1.0.229 SerializeMap::serialize_entry for %s (%#x)' % (describe(r), r['start'])
    return delta


BASE_DELTA = census.build_delta
verify, generate, sha, Node = census.verify, census.generate, census.sha, census.Node

if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--generate', type=Path)
    parser.add_argument('--verify', action='store_true')
    parser.add_argument('--rebuild', action='store_true')
    a = parser.parse_args()
    generate(a.generate) if a.generate else verify(a.rebuild)
