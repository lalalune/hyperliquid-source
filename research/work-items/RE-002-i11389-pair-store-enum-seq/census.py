"""RE-002 (11389): serde_json pretty collect_seq over a tree-or-deque pair store whose value holds an enum.

Same comparison and options as the pair-store collect_seq census (RE-002-i3929-pair-store-json-seq). The harness
is that census crate c plus one pair (H160, (u64, Role)), with Role from a separate crate:
--generate DEPS, --verify, --verify --rebuild.
"""
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    'psj_census_for_enum_seq', HERE.parent / 'RE-002-i3929-pair-store-json-seq/census.py')
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)

WINDOW_PREFIX = 'node115-i11389-psenum-'
PACKET_REL = HERE.relative_to(census.ROOT).as_posix()
census.HERE = HERE
census.PACKET_REL = PACKET_REL
census.WINDOW_PREFIX = WINDOW_PREFIX
census.CRATES = ['hl_i3929_psj_c']


def value_writer(record):
    rows = [c for c in record['calls'] if 'hl_i11389_role..Role' in c['callee']]
    assert len(rows) == 1, record['id']
    return rows[0]['destination']


def build_delta(records, bodies_sha, census_sha):
    delta = BASE_DELTA(records, bodies_sha, census_sha)
    for w, r in zip(delta['windows'], records):
        w['label'] = ('serde_core 1.0.229 Serializer::collect_seq for serde_json PrettyFormatter over a '
                      'tree-or-deque pair store: key a 20-byte hex value (impl-serde serialize_raw), value '
                      '(u64, E) with E a unit enum written out of line by %#x as technical or treasury (enum name not established) (%#x)' % (value_writer(r), r['start']))
    return delta


def enum_names(start=0x29ac350, size=0x80):
    """Read the strings that the out-of-line enum writer loads with lea rsi, [rip + disp32]."""
    import struct
    node = Node()
    code = node.code(start, start + size)
    data = node.data
    phoff, phentsize, phnum = struct.unpack_from('<Q', data, 32)[0], *struct.unpack_from('<HH', data, 54)
    loads = [struct.unpack_from('<IIQQQQQQ', data, phoff + i * phentsize) for i in range(phnum)]

    def read(va, n):
        for p in loads:
            if p[0] == 1 and p[3] <= va < p[3] + p[5]:
                return data[p[2] + va - p[3]:p[2] + va - p[3] + n]

    out = []
    for i in range(len(code) - 7):
        if code[i:i + 3] == bytes([0x48, 0x8d, 0x35]):
            disp = struct.unpack_from('<i', code, i + 3)[0]
            out.append(read(start + i + 7 + disp, 9))
    return out


BASE_DELTA = census.build_delta
verify, generate, sha, Node = census.verify, census.generate, census.sha, census.Node

if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--generate', type=Path)
    parser.add_argument('--verify', action='store_true')
    parser.add_argument('--rebuild', action='store_true')
    parser.add_argument('--names', action='store_true')
    a = parser.parse_args()
    if a.names:
        print(enum_names())
    else:
        generate(a.generate) if a.generate else verify(a.rebuild)
