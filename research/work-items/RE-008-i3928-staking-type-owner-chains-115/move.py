"""Move the three PendingWithdrawals readers registered under foundation to staking, in place, and correct the
label of the ActionTracker visit_seq 0x2fc8920 that named EpochVote.

Ids, extents, sources, evidence and relocations stay as they are. The JSON reader 0x404eaa0 gets the
dependency tag that its JSON twin 0x1ea05e0 already carries. Run once from the repository
root; a second run changes nothing.
"""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
MOVES = dict()
MOVES[0x1b9b820] = ('fp-foundation.json', 'PendingWithdrawals MessagePack any_inner reader for CStaking.pending_withdrawals (0x1b9b820)')
MOVES[0x4936050] = ('fp-foundation.json', 'PendingWithdrawals MessagePack any_inner reader for CStaking.pending_withdrawals (0x4936050)')
MOVES[0x404eaa0] = ('foundation-p07-json-second-band.json', None)
RELABEL = dict()
RELABEL[0x2fc8920] = ('fp-staking.json', 'ActionTracker derive visit_seq over SeqDeserializer, loads struct ActionTracker with 4 elements (0x2fc8920; harness body compiled as EpochVote visit_seq)')
DEPENDENCY = dict()
DEPENDENCY[0x404eaa0] = 'vendored-crates'


def main():
    for shard in sorted(set(s for s, _ in list(MOVES.values()) + list(RELABEL.values()))):
        path = ROOT / 'research/byte-windows' / shard
        src = path.read_text()
        d = json.loads(src)
        assert json.dumps(d, separators=(',', ':')) + '\n' == src, shard
        for w in d['windows']:
            if w['target'] == 'node115' and w['start'] in RELABEL and RELABEL[w['start']][0] == shard:
                w['label'] = RELABEL[w['start']][1]
                print('%#x %s relabelled' % (w['start'], w['id']))
            if w['target'] == 'node115' and w['start'] in MOVES and MOVES[w['start']][0] == shard:
                w['component'] = 'staking'
                if MOVES[w['start']][1]:
                    w['label'] = MOVES[w['start']][1]
                if w['start'] in DEPENDENCY:
                    w['dependency'] = DEPENDENCY[w['start']]
                print('%#x %s -> staking' % (w['start'], w['id']))
        path.write_text(json.dumps(d, separators=(',', ':')) + '\n')


if __name__ == '__main__':
    main()
