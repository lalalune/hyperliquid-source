"""Second-build check of the direct Action dispatcher and cancellation objects."""
import sys
from pathlib import Path

from compare import compare_build, require, scope, target, uw


def compare(first, second):
    image, plan = uw.load_target(), scope()
    target(image, plan)
    for job in ('dispatch', 'cancel'):
        left, before = compare_build(image, plan, first / job)
        right, after = compare_build(image, plan, second / job)
        require(set(left) == set(right), 'repeat code hits')
        require([(a, status) for a, status, *_ in before] ==
                [(a, status) for a, status, *_ in after], 'repeat differences')
        for a, witness in left.items():
            for k in ('body', 'fields', 'cie', 'fde', 'back', 'lsda', 'exits', 'switch'):
                require(witness.get(k) == right[a].get(k), f'repeat {job} at {a:x} {k}')
        same = sum(w['obj'] == right[a]['obj'] for a, w in left.items())
        print(job, len(left), 'repeat pairs,', same, 'also have identical object digests')


if __name__ == '__main__':
    compare(Path(sys.argv[1]), Path(sys.argv[2]))
