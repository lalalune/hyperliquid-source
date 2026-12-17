# RE-009 #3910 storage | Normal cleanup of wrapped snapshot entries

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
based on 3be456798dda5fab5d9a7b515abbf979319a9431. Independent MIT Rust in
src/node115-snapshot-selectors/lib.rs, existing Cargo.lock.

## Reproduce

Linux x86-64 with rustc 1.95.0, Python 3 and Capstone 5.0.7 from repo root

    d=research/work-items/RE-009-node115-explicit-snapshot-singleton
    python3 $d/ring-traversal/verify.py
    for v in wrapper-admission/replay.py parser-continuation/verify.py consumer-join/verify.py singleton-output/verify.py accumulator-return/verify.py ring-dropper/verify.py; do python3 $d/$v; done
    for mode in '' --release; do cargo test --offline --locked $mode --manifest-path src/node115-snapshot-selectors/Cargo.toml; done

## Evidence

Change types: non-ui
Test results: offline-log.txt records repeated opt 0/3 builds, source hash,
inputs, expected and actual stdout hashes and six detected single-bit changes.
regression.txt covers 11660 preceding traces and Cargo. The compiled
comparison also reproduced the sibling ring-dropper/offline-log.txt.
Proof of change: accumulator-return deferred the whole ring effect.
driver.rs now connects finish_selector via discard_ring to the new
discard_snapshot_ring using the same state saved by insert. Tests supply
clean-room entry words and observe reads and releases through worker return.
Runtime logs: offline-log.txt and results.json. Only fixture Rust executes.

instructions.txt covers both ELF VA entries through normal ret at +0xe7.
Complete 341-byte FDE hashes are in the log. The worker+0x5b5 edges
verified in accumulator-return and ring-dropper choose 0x25006c0 or
0x24ff0b0. Respectively their +0x7f and +0xbb calls enter 0x24a9b70 or
0x24aa210 at payload offset 24. Both loops load size first, reading +8
only for nonzero size and passing [pointer, size, 0] via slot 0x64df4a0.

The four header words are interpreted as capacity, base, head and length.
Zero length skips both loops. The unsigned conditional move subtracts
capacity at most once. The unsigned above branch splits at the allocation
end only when length exceeds the remaining space. The second loop restarts
at base. Each advances 96 bytes. The caller retains outer release.

## Limits

The oracle follows decoded register operations, counters and branch edges.
Tests include capacities 0 through 7, full and empty lengths, once-offset
heads, zero and maximum sizes and wrapping tokens. Synthetic extremes
exercise arithmetic only. Unknown helper rejection is a Rust guard.
Valid bounded rings are assumed. No actual allocation, payload internals,
unwind execution, byte masks, new registration or acceptance gate.
Next resolve the nested first payload discriminator at 0x24a9b70 and
0x24aa210 against the shared field layout.
