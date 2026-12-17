"""RE-002 (#3929): ruint 256-bit mul_mod and the 257-bit by 256-bit remainder of add_mod.

Same comparison and options as the pair-store collect_seq census, with another harness:
--generate DEPS, --verify, --verify --rebuild.
"""
import importlib.util
from pathlib import Path
import re

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    'psj_census_for_ruint', HERE.parent / 'RE-002-i3929-pair-store-json-seq/census.py')
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)

WINDOW_PREFIX = 'node115-i3929-ruintmod-'
PACKET_REL = HERE.relative_to(census.ROOT).as_posix()
NAMES = {'mul_mod_by_ref': 'Uint<256, 4>::mul_mod_by_ref',
         'div_rem_bits_plus_one': 'Uint<256, 4>::div_rem_bits_plus_one, called by add_mod'}
census.HERE = HERE
census.PACKET_REL = PACKET_REL
census.WINDOW_PREFIX = WINDOW_PREFIX
census.CRATES = ['hl_i3929_ruint_mod']
census.SEQ = re.compile(r'^_ZN5ruint7modular.*(' + '|'.join(NAMES) + ')17h[0-9a-f]{16}E')


def build_delta(records, bodies_sha, census_sha):
    delta = BASE_DELTA(records, bodies_sha, census_sha)
    for w, r in zip(delta['windows'], records):
        name = NAMES[census.SEQ.match(r['source_symbol'])[1]]
        w['label'] = 'ruint 1.20.1 %s (%#x)' % (name, r['start'])
        w['dependency_identity'] = 'vendored-crates:ruint'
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
