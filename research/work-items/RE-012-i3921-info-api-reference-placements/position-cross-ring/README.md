# RE-012 #3921 Info API cross margin from wrapped account positions

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Baseline 1aa9bc8e06f129ecc1d89c92693a35e2b0d7fd97, component info-api.

## Evidence

Change types: non-ui
Runtime logs: [target FDE disassembly and Rust replay](offline.log), [focused checks](tests.log).
Proof of change: project_account now computes the previously supplied mode-zero available amount for ring accounts and null tree roots. It reuses the account probe, isolated branch, tier selector, margin and price calculations. project_isolated preserves its original CrossMode boundary. The caller word from the pair of calls at 0x2c80013/23 remains an explicit callback.

At 0x2f06622 SETNE clears SIL for zero mode. At 0x3beb7ba the resulting branch passes EDX zero and ECX 2 through slot 0x64e6d20. In 0x3beb980 the ring splits at capacity with stride 72. The accumulator starts with account +72. At 0x3bebb13 the zero flag argument excludes any nonzero stored mode before mark access. Remaining asset keys modulo 10000 select the word at mark +32, stride 96. Slot 0x64e95d8 leads to 0x448b800. For mode zero and rounding selector 2 the two relevant words are the checked signed product at +8 and tier requirement at +16. The stored +8 adjustment is ignored.

The signed accumulator saturates per addition at 0x3bebbf2. The independently unsigned requirement sum saturates on carry at 0x3bebbfe. A negative signed interpretation reaches the exceptional edge at 0x3beb7df only after the fold. Subtraction saturates before adding the caller word and displayed-position margin. The other two output words are unused here. Assume returning overflow diagnostics and valid immutable snapshots. Local stops distinguish malformed data and unsupported non-null tree iteration from actual target outputs.

Test results: 939/939 at each of opt 0 and 3, including 869 numeric comparisons of product, balance, adjustment and price bits or absence. Includes all seven ring heads, empty and wrapped ranges, excluded invalid marks, distinct tiers, signed endpoints, requirement sign boundary, later mark error precedence and 64 multi-account integrations. Seven CrossTree cases are exclusions, not target equivalence. Test inputs are synthetic. The oracle uses explicit logical row order and fixed tier arithmetic. Historical regressions retain their hashes.

## Reproduce

From repository root with work/ present and Capstone installed. Versions, source hashes, range digests, one-bit controls and relocations in offline.log. Text file offsets equal VA minus 4096.

```sh
p=research/work-items/RE-012-i3921-info-api-reference-placements
python3 -B "$p/position-cross-ring/replay.py" | diff - "$p/position-cross-ring/offline.log"
bash "$p/position-accounts/tests.sh" position-accounts/replay position-isolated/replay position-context/replay
make verify catalogue-check
```

Only independent Rust executed. No dependency or lockfile change. No compiled placement, normalization or gate requested. Next resolve the non-null tree step at 0x37c5ba0 and validate its traversal order against the cross fold.
