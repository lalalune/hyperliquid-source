# RE-009 #3923 · Parallel holdings on isolated-only dexes

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static only: neither the captured
binary nor anything compiled here is run. Question: what do the two 2,694-byte rayon helpers 0x5b389b0 and
0x5b3aea0 collect, and which source gives their bytes?

## Result

| Range | Raw equal | Equal outside relocations | Fields |
| --- | ---: | ---: | ---: |
| 0x5b389b0..0x5b39436 | 2580/2694 | 2550/2550 | 36 |
| 0x5b3aea0..0x5b3b926 | 2581/2694 | 2550/2550 | 36 |

Relocation-qualified, not raw-equal. The exception tables are equal too. One compiled body serves both ranges. Both are
rayon's `bridge_producer_consumer::helper` with an inlined closure, tagged `vendored-crates`: no first-party credit.

## Observations

- Input is a slice of 0x60-byte `IndexMap` buckets: value at 8, 20-byte key at 0x48. The last value byte is a class.
- Class 4 is skipped if the byte at +0x148 of the first capture is set. Any other class is skipped if the byte at
  +0x149 is set or the class is below 2.
- The rest runs over 0x510-byte dexes and is the body of 0x2a91740 (`scan::holding`), twice: once for the first row
  and once in the loop behind it. A dex is left out if the chain byte is 2, its index is below 110 and the user is
  its deployer, or if any of its markets has a zero byte at +0x1c. Otherwise 0x447c3b0 gives an amount, and a
  positive one makes a (dex index, amount) pair.
- Users without a pair are left out. The others form 0x30-byte rows, which the callers 0x5b335f0 and 0x5b339a0
  gather.
- The panic sites are `l1/src/perp_meta.rs:163:38` and `l1/src/asset/pdi.rs:32:14`, as in 0x2a91740.
- The helpers differ in one callee, their `in_worker`. Each `in_worker` runs one join closure, which calls back to
  the helper it came from: 0x59ee530 to 0x59e1f70 to 0x5b389b0, and 0x59ee920 to 0x59e3e90 to 0x5b3aea0.

## What gave the match

- The closure of `RE-004-i3908-b10-cap-count-scan-and-amount`, with the user captured by reference. Its
  `Deployer::is(self, user: User)` in a module of its own keeps the copy of the key before the comparison.
  `is_deployer` and `info` are ordinary upstream functions: written into the closure they make it too large for
  LLVM to inline twice.
- `skip_others || class < C2`. The other order gives two branches instead of `setb` and `or`.
- The inner closure returns `Option<Vec<_>>`, and the row is built by the outer one.
- Layout: the closures and `from_iter` in the unit of the helper, the linked list code and `in_worker` elsewhere.

## Inference and limits

- Names are ours or those of the packet above. What the classes, the switches and the chain byte mean is open.
- 0x447c3b0 is declared here; its own evidence is in the risk packets.
- The probe has one helper, not two. That #115 has two is observed; why is not known.
- The two source positions are recorded, not reproduced by the probe.
- The unit count and the `ballast` modules only move the unit boundary and say nothing about the original.
- Component `exchange` as for the callers; the inventory lists the bodies under abci. No gate changes.

## Reproduce

From the repository root, with rustc 1.95.0, Python 3.12 and pyelftools:

    python3 research/work-items/RE-009-i3923-abci-dec24-isolated-dex-holdings/verify.py --self-test --rebuild
    python3 -m unittest tests/test_abci_i3923_dec24_isolated_dex_holdings_115.py

`--rebuild` compiles `probe/` twice in different directories, each with an empty CARGO_HOME, and compares both with
`bodies.bin`. Rayon, indexmap and their dependencies are path patches to vendored crates in `src/`; `Cargo.lock` has
no registry entry. `--self-test` requires 16 corruption controls to fail for the stated reason. Output:
[offline.log](offline.log).
