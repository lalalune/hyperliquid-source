"""RE-001 #3906. Round to User set visitor."""
import argparse
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-hip3-sets-27ed200'))
from users import JSON, NEXT, edge, lea, run

CASES = {0x27e8f70: (774, 0x2d672f0, 0x2d673e1, 0x1ddebf0, JSON, 0x27e90d7, 0x27e9153)}


def anchors(t):
    edge(t, 0x1f4a3a0, 0x1f4a654, 0x2d672f0)
    edge(t, 0x1f4a3a0, 0x1f4a8a5, 0x2d672f0)
    if not (t.read(lea(t, 0x1f4a843), 12) == b'round_to_val'):
        raise AssertionError()
    if not (t.read(lea(t, 0x1f4a902), 13) == b'initial_round'):
        raise AssertionError()
    edge(t, 0x1ddebf0, 0x1ddeda8, 0x1e2bb70)
    edge(t, 0x1e2bb70, 0x1e2bf06, NEXT)
    edge(t, 0x2d672f0, 0x2d67525, 0x27ca2b0)
    edge(t, 0x27ca2b0, 0x27ca3ed, 0x1e2bb70)
    edge(t, 0x27ca2b0, 0x27ca57d, 0x2da40b0)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('deps', type=Path)
    parser.add_argument('--write', action='store_true')
    run(parser.parse_args(), HERE, CASES, 'alt_state_decode::Round', 0x64e6848, 0x2da40b0, 0x277a6e0, anchors)
