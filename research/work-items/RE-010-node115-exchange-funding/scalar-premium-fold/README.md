# RE-010 #3919 exchange — scalar funding collector

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 7f21f18d2f99514a8d8d5c84635931ecb883bada. MIT. Static only.
The previous Rust producer could project one answer or consume prepared rows.
It lacked the intervening ordered fold of asset IDs into a folder. This adds
`CollectedPremium::fold` and `FoldError` in src/node115-funding-read-reset
(producer.rs and lib.rs), with tests/scalar_fold.rs. No dependency changes.

## Reproduce

From repository root on Linux x86-64 with the versions in results.txt and
the existing Cargo.lock, run

```sh
d=research/work-items/RE-010-node115-exchange-funding/scalar-premium-fold
bash "$d/run.sh" > work/i3919-results.txt
diff -u "$d/results.txt" work/i3919-results.txt
diff -u "$d/fold.asm" work/i3919/fold.asm
cargo test --offline --locked --manifest-path src/node115-funding-read-reset/Cargo.toml --target-dir work/i3919
```

## Evidence

Change types: non-ui

Test results: tests.txt records nine passing tests. results.txt records
800/800 matching traces for each of debug and release, with 731 normal exits,
50 first bounds exits and 19 second bounds exits. The same inputs exercise
892 present and 490 absent callbacks. Source hashes identify the tested edits.

Proof of change: fold.asm shows the complete linked ELF VA FDE
[0x24e5d00,0x24e5f87), checked by exact_fde. At 0x24e5db5 equality skips
the asset before the multiply-high reduction at 0x24e5de3. The tests at
0x24e5e11 and 0x24e5e22 precede addressing rows of 288 and 96 bytes.
0x24e5e57 calls through 0x64e5f70 with full ID, first row address and raw
oracle. The zero second return word selects the original oracle and sets
the flag. The stores at 0x24e5ec1..0x24e5ed6 append three words.
Book and oracle are inferred names following RE-014-funding-collect-115.

Runtime logs: results.txt includes example inputs and ordered outputs from
the Rust probe. replay.py uses the existing RE-014 static instruction evaluator
on the authenticated FDE, with its deterministic premium and growth stubs.
It compares callback arguments, full returned rows including incoming prefix,
or the first bounds exit with index and length. Reversing SETE or JE in
the evaluator independently changed 25/30 traces each. No captured execution.

## Limits

The fold takes a fallible callback. Callback errors are a Rust stop boundary.
No native panic cleanup, allocation events, capacity, physical tree identity,
parallel scheduling or compiled instruction equality is claimed. No masks,
registry entry or gate requested. Next connect the actual premium calculation
through the fold to the sample writer and check both result paths.
