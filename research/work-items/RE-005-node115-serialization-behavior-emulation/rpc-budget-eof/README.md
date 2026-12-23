# RE-005 #3907 · Which RPC error takes precedence over truncated input?

Serialization, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision b8f450ac067ee89fd4bd341d1426fbfa7e6a5b2a.

## Reproduce

Bash from root, Python 3.12.3, Capstone 5.0.7, Cargo and Rust 1.95.0.
The adjacent rpc-marker-exits module supplies raw FDE comparisons.
Only local Rust probes execute. The target is read as data.

    set -eu
    p=research/work-items/RE-005-node115-serialization-behavior-emulation/rpc-budget-eof
    bash "$p/build.sh"
    python3 -B "$p/check.py" work/i3907/budget-{a,b}/probe >work/i3907/budget.log
    cmp "$p/offline.log" work/i3907/budget.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: Prior invalid marker traces had a fixed budget.
This Rust probe precharges DecoderImpl through its public API and
compares the remaining length, cumulative charge, error tag and
additional count against static execution from both RPC entries.
The cases cover missing markers and every incomplete fb/fc tail at
the request, response, Result and client tags, including a second
client prefix using widened encodings. Two status encodings end
immediately before the option byte.

At ELF VA 0x582115e the overflow branch precedes the store at
0x5821168. The later budget branch at 0x582116f observes the new
charge. Status uses 0x5aac826, 0x5aac834 and 0x5aac83b for one byte.
On overflow, the prior successful charge survives. Ordinary budget
failure stores the attempted total. Both return tag 2 without consuming
the failed field. Exact budgets reach tag 0 with one missing byte for
absent markers or status. For partial integers only the marker is
consumed. At 0x582250f the original remaining length is subtracted
from 3 or 5, leaving the tail untouched. Additional is at error +8.

Runtime logs: [offline.log](offline.log) lists request (0) or response
(1), limit, prior charge, optional wire hex and raw record. After the
probe hashes the four result columns replace the record, with zero
standing in for the inactive additional field. Visited bytes, FDEs,
call destinations and individual mutation outputs follow.

## Implementation and comparison

Test results: Two identical offline locked release probes each matched
185/185 cases (37 inputs at five budget boundaries). Replay reproduced
the log exactly. Mutations to three shortfall constants, two limit
conditions and one overflow condition all changed the observed result.
The four previously placed FDEs compare equal over 1,937 bytes without
masks. These bytes come from the registered builds, separate from
the new probe. Repository make verify failed an unrelated exchange
perp_trade_limits.rs packet digest after signature and import checks.

## Results and limitations

This establishes selected error states under synthetic initial charges.
No successful payload, unwind, new registry entry or identity gate
is claimed. Next compare the first payload reader following a valid
client error discriminant, including its charge and cursor handoff.
