"""Reconstruct the exact two pre-change source files from the pinned forward patch."""
from difflib import unified_diff
from hashlib import sha256
from pathlib import Path
import re

HERE = Path(__file__).resolve().parent
STATE = 'src/node115-abci/src/state/'
TRACKERS = STATE + 'state_trackers.rs'
WIRE = STATE + 'named_checkpoint_typed/wire.rs'
TEST = 'src/node115-abci/tests/reserve_ntl_115.rs'
PATCH = 'abe2f93d10d6481ddf21ef6dca785fcc36b23c13d17697f317d955cc0f2aa04a'
OLD = {
    TRACKERS: '47f3899f7d0b7024a90c99839c64d023c459306fbc6ede3ac3ecdc8bde0aa2d3',
    WIRE: '4d29755346a1600788e6f9ed30b33b89a5d9ffcf52a5c94b4fe90eca74cd0a74',
}
NEW = {
    TRACKERS: '9ef064fe38018cea114c2395e1a9202fd7d4a0a400ce70c87b4e7ec399e29175',
    WIRE: '0a25b21309fbceb8bd5384b97b71841ccd40fb2ddaa2f925569ca808f8613dc7',
    TEST: 'cf7d31795c97eb5698cf478da28f6e5ab5d47d4f18850ad96f71de40df697f8d',
}


def check(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return sha256(data).hexdigest()


def changes(name):
    patch = (HERE / 'forward.patch').read_bytes()
    check(digest(patch) == PATCH, 'patch pin')
    parts = re.split(r'(?m)^--- a/', patch.decode())[1:]
    check([part.splitlines()[0] for part in parts] == list(OLD), 'forward patch scope')
    section, = [part for part in parts if part.startswith(name+'\n')]
    check(section.splitlines()[1] == '+++ b/'+name, 'patch destination')
    pieces = re.split(r'(?m)^@@ -\d+,\d+ \+\d+,\d+ @@\n', section)
    check(len(pieces) == 3, 'hunk count')
    for piece in pieces[1:]:
        lines = piece.splitlines(keepends=True)
        check(all(line[0] in ' +-' for line in lines), 'patch line')
        yield tuple(''.join(line[1:] for line in lines if line[0] != exclude).encode()
                    for exclude in ('+', '-'))


def previous(path: str, current: bytes) -> bytes:
    """Only accept the pinned post-change file, reconstruct and check both directions."""
    path = Path(path).as_posix()
    name, = [k for k in OLD if path == k or path.endswith('/'+k)]
    check(digest(current) == NEW[name], 'current source pin')
    prior = current
    for before, after in changes(name):
        check(prior.count(after) == 1, 'reverse context')
        prior = prior.replace(after, before, 1)
    check(digest(prior) == OLD[name], 'historical source pin')
    replay = prior
    for before, after in changes(name):
        check(replay.count(before) == 1, 'forward context')
        replay = replay.replace(before, after, 1)
    check(replay == current, 'source round trip')
    return prior


def verify(root):
    reconstructed = {}
    patches = []
    for name in NEW:
        data = (root / name).read_bytes()
        check(digest(data) == NEW[name], 'source pin '+name)
        if name in OLD:
            before = previous(name, data)
            reconstructed[name] = before
            patches += unified_diff(before.decode().splitlines(True), data.decode().splitlines(True),
                                    'a/'+name, 'b/'+name)
            print(name, digest(before), '->', digest(data))
        else:
            print(name, 'new', digest(data))
    check(''.join(patches).encode() == (HERE / 'forward.patch').read_bytes(), 'canonical patch')
    return reconstructed


if __name__ == '__main__':
    import sys
    verify(Path(sys.argv[1]) if len(sys.argv) > 1 else Path.cwd())
