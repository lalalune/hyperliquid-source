"""RE-005 #3912. The JSON DelayedAction reader at 0x3fd7b40.

Same options and checks as ../RE-005-i3912-buffered-dex-vote-match/check.py, which this file loads.
"""
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('buffered_readers', HERE.parent / 'RE-005-i3912-buffered-dex-vote-match/check.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)
M.HERE, M.REL, M.PREFIX = HERE, HERE.relative_to(M.R.ROOT).as_posix(), 'node115-aw-json-delayed-action-'
M.VOTE = 'struct %s with %d elements'
M.READERS = {0x3fd7b40: ('DelayedAction', 6, 'serde_json')}
M.CALLERS = {'serde_json': 0x38aeb70}


def pick(build, start):
    """The one deserialize_struct instance of the text reader with the expectation string."""
    text = M.expectation(start)
    row, = [r for r in build.functions if 'serde_json..de..Deserializer' in r[0] and 'deserialize_struct' in r[0]
            and any(k == 'strings' and text in v for _, (k, v) in r[2])]
    return row


M.pick = pick
check = M.check

if __name__ == '__main__':
    M.main()
