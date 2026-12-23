"""RE-005 #3912. The buffered VoteGlobalVaultModification reader (rmp_serde error) at 0x3a6f630.

Same options and checks as ../RE-005-i3912-buffered-dex-vote-match/check.py, which this file loads.
"""
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('buffered_readers', HERE.parent / 'RE-005-i3912-buffered-dex-vote-match/check.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)
M.HERE, M.REL, M.PREFIX = HERE, HERE.relative_to(M.R.ROOT).as_posix(), 'node115-aw-buffered-vault-modification-'
M.VOTE = 'struct %s with %d elements'
M.READERS = {0x3a6f630: ('VoteGlobalVaultModification', 9, 'rmp_serde')}
M.CALLERS = {'rmp_serde': 0x3b28860}


def pick(build, start):
    """The deserialize_struct instance with the expectation string and the error type."""
    text, method = M.expectation(start), 'rmp_serde..decode..Error$u20$as$u20$serde_core'
    row, = [r for r in build.functions if 'ContentDeserializer' in r[0] and 'deserialize_struct' in r[0]
            and any(k == 'strings' and text in v for _, (k, v) in r[2])
            and any(k == 'symbol' and method in v for _, (k, v) in r[2])]
    return row


M.pick = pick
check = M.check

if __name__ == '__main__':
    M.main()
