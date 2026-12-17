# RE-001 #3906 foundation 29 — which parent follows a missing leaf/.?

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Test base `a8a597a5cd2e3aaf821bf7a9f781c8ba301a7277`. MIT.
The sole Rust unit in `src/node115-recursive-directory-create` is lib.rs.
It depends only on std (Unix byte paths, DirBuilderExt, metadata and io).
The previous last-slash split scheduled an extra mkdir for the leaf.

## Observations

The verifier uses original ELF VAs, reads five actual .eh_frame entries,
decodes their full extents and checks internal immediate jump destinations.
The log includes selected operands and unmasked bytes. The RE-012
recursive-directory-create-115 and reverse-path-components-115 packets
supply the surrounding error dispatch and cursor interpretation.

* The search constructs a cursor with states 1/2 at 0x5c8f73d. Both search
  and collection call through RELATIVE slots 0x64e0938 and 0x64e09b0.
  Their absolute-path branches call 0x5c8e790 at 0x5cab5f4 and 0x5c8e9a6.
* The backwards slash scan at 0x5c8e7ff counts the delimiter too (r8).
  At 0x5c8e825 an empty suffix keeps tag 10. Length one goes to
  0x5c8e861 where byte 0x2e branches around the tag 9 assignment.
  The iterator subtracts the consumed length and loops on 10 at
  0x5cab633. The remaining-view loop subtracts only skipped suffixes.
* The search saves the parent length and pointer at 0x5c8f76c and
  0x5c8f792. The current pair still supplies the short copy at 0x5c8f96e.
  Errno 2 selects the zero leaf at 0x5ca1989 via table 0x948920.
  The zero-kind path increments the count, reloads the parent pair and
  loops at 0x5c8fb6a. Collection stores current pairs before advancing
  (0x5c8feae). Replay reads backwards in 16-byte steps (0x5c8ffe0).
  Both short calls resolve to mkdir. Replay kind zero fails the kind 12
  test at 0x5c901ad and branches to 0x5c90243.

## Inference and test

For a writable absolute temporary root R with no parent directory named
P under it, R/P/leaf/. loses /. then /leaf in one reverse step.
The next attempt is R/P. If this succeeds, only R/P/leaf/. is replayed.
Linux returns ENOENT with leaf still absent. The base returned success
because it inserted R/P/leaf. The fix uses Path::parent and retains each
unmodified borrowed view for attempts. A positive case covers P//.//leaf///.

## Evidence

Run from the checkout root with the base commit available.

```sh
make doctor
make verify
p=research/work-items/RE-001-node115-part-foundation-29-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py"
```

offline.txt captures verifier stdout. The script rejects a changed dot
immediate in a private buffer, compiles the base implementation with the
new tests using rustc +1.95.0 and requires the trailing-dot failure.
It runs cargo +1.95.0 test --offline --locked -j2 with isolated work paths
and one test thread. Ten Rust tests passed. Only project Rust ran.
This is a static inference conditional on filesystem outcomes. Indirect
CFG completeness, races, allocation, unwind, error ABI and compiler identity
remain unproved. The four creation/cursor windows already appear in the
catalogue. No new window or gate credit.
