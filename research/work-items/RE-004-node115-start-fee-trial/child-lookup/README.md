# RE-004 #3913 · Child rows forwarded to the fee-trial action

Fees on Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `647f2a90888e0fdae23a9b4c019932d07a5f7b5d`. Static comparison.
Independent MIT Rust probe using the existing licensed vendor trees
(indexmap 2.10.0, equivalent 1.0.2 and hashbrown 0.15.2).

## Evidence

Change types: non-ui

Proof of change: The wide-caller packet bound a call to an unmeasured
lookup. Both trial wrappers call it directly at ELF VAs 0x51335f7 and
0x5133787. Its second direct call now resolves to the very search symbol
compared below in the same object. Two clean offline builds agree.

| ELF VA, end exclusive | Raw equal | Outside relocations | Placed | Allocation |
|---|---:|---:|---:|---|
| 0x4716880..0x471694d | 191/205 | 189/189 | 205/205 | indexmap get specialization |
| 0x3ee6c20..0x3ee6d4c | 268/300 | 268/268 | 300/300 | hashbrown RawTable find specialization |

Test results: CIE and FDE instructions match without a padding difference,
no LSDA. The 12 four-byte PC-relative operands are the only fields excluded
in the middle column. The final comparison uses no mask. Each of 505
individual low-bit flips in placed text differs. Changing any of the five
diagnostic lines fails the location check. The Rust test covers absent
versus present-empty, singleton mismatches at all 20 byte positions,
and multi-entry hit and miss. Only the newly compiled test runs.

Runtime logs: offline.log has raw target and object bodies, hashes, actual
relocations, CFI, location checks, caller bytes and negative results.
tests.log records the focused Rust test. Propose both hex files at source
offset zero for dependency review only. No first-party or gate credit.

## Reproduce

Repository root, Python 3.12.3, Capstone 5.0.7 and rustc 1.95.0 Linux x86-64.

```sh
p=research/work-items/RE-004-node115-start-fee-trial/child-lookup
mkdir -p work
python3 -B "$p/verify.py" > work/child-trial.log
cmp work/child-trial.log "$p/offline.log"
cargo +1.95.0 test --offline --release --locked --quiet --manifest-path "$p/Cargo.toml" --target-dir work/i3913lookup/tests
rustfmt +1.95.0 --check "$p/lookup.rs"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The replay uses cargo rustc --release --locked --offline with --emit=obj,
one codegen unit, optimization level 3 and overflow checks. Only the two
vendor path prefixes are remapped for file metadata. The compiler generates
the file suffixes, lengths, lines and columns. Each Location is compared
as a 24-byte record plus its resolved file bytes. Log tuples give location
VA, path VA, path digest, length, line and column. The probe retains insert
and swap_remove as other users of the same helpers to reproduce outlining.

## Observations and limits

Length at +0x10 selects null, a singleton 20-byte comparison at entry
+0x20, or the table at +0x18. A hit reads the index at result minus eight,
checks it against length and uses stride 0x38. The child vector starts
at entry offset zero. Its element type here models only the observed
64-byte stride. The table search checks candidate addition, probe movement
and the entry index. Panic slots 0x64df520 and 0x64df620 resolve to
0x1681da0 and 0x1680cbf respectively. Panic bodies remain outside scope.

The first hashbrown 0.15.4 build matched text outside relocations but
reported raw/mod.rs lines 91, 1919 and 90 versus 89, 1886 and 88.
The replay retains that version as a negative control with the same path
remapping. The target file names 0.15.2. Matching this instance does not
identify every dependency revision. The direct hash destination 0x4717440
is bound but its Rust extent is 388 versus 363 bytes. No truncated comparison
or credit for it. Next isolate the build difference for that helper.
