# RE-010 · #11358 · Locus user rows for createSubAccount

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `ac32790c18811b1ea0e256c81f831141f7f6c64e`. Components are action-dispatch
and its caller in hl-node. Addresses below are ELF virtual addresses.

## Question

Does a derived address with only a Locus `ust` row block creation? Does a
successful creation give the child a row before its first action or transfer?
This tests one of the 55 candidate writers in
[the census](../RE-010-i11358-locus-ust-writers/writers.tsv). The prior
[handler analysis](../RE-010-node115-sub-account-handlers/README.md) identifies
the wrapper and address derivation. The earlier
[integration](../RE-010-i11358-sub-accounts/README.md) records the missing
table check. Its address vectors supply the Rust tests.

## Target observations

[verify.py](verify.py) checks the digest and FDEs, decodes the call from
`0x2c185b7` to `0x285c7e0` and interprets two slices with the repository's
Python instruction model. The capture is only read as data.

* After address derivation, `0x285c851` reads the status and the 20-byte
  address. The count at `+0x978` selects empty, singleton or hashed lookup.
  For one entry the key is at row `+0x48`. Flipping any one of its 20 bytes
  gives a miss. For two entries with the same synthetic hash the actual
  probe at `0x26fe6d0` distinguishes both keys from a third. A hit writes
  the colliding address and tag `0xe7` at output `+0x10` (`0x285cae2`),
  then error kind 15. A miss reaches `0x285c8fe`, ahead of the owner's
  volume call at `0x285c960`. The volume calculation is outside the slice.
* On success, starting at `0x285d01d` with the registered address in
  `rsp+0x20`, the probe uses the table at `+0x980`. At `0x285d0bd` the
  handler calls `0x26f6bd0` on the map at `+0x968`. We follow the insertion
  through its return to `0x285d0c2`, before spot initialization. Both
  counts advance. Each new 96-byte row has the child key, weight zero
  at row `+0x10` and the initial time word `0xf6401a` at row `+0x38`.
* In-memory controls change the error immediate at `0x285cae7` from
  `e7` to `e6`, and the key-store displacement at `0x26f6d7e` from
  `48` to `49`. Each must cause its own specific mismatch.

## Rust behavior and limits

The dispatcher already checks `TradingState.users` before volume and label
validation. The caller now includes replay membership when it constructs
that view. It keeps the existing spot and perpetual balance checks for
older or incomplete ledgers. A balance in isolation remains a conservative
fallback. It cannot prove target membership. The success callback inserts the child
using `ReplayLedger::ensure_ust_row`. The owner pays the action weight.
The child gets no nonce ring. The replay codec represents the initial time
as no previous charge.

The synthetic tables have spare capacity. The hash call is supplied with
a constant result to force collisions. Address derivation, name validation,
fee selection, allocator growth, the other router copies and the other
writers are outside this check. No historical rows are synthesized. No
compiled comparison, normalization, registry change or gate is claimed.
A remaining question is which other writers can create a row in the
absence of both a charge and a balance movement.

## Reproduction

From the repository root on Linux x86-64 with Python 3.12.3 and rustc
1.95.0 (59807616e), see [offline.log](offline.log). The unchanged
`src/hl-node/Cargo.lock` hashes to
`0e8b006937501c3292a228306ad404cafb50e7849f93a3a00dab56f63a79a113`.
The build used four Cargo jobs, test and dev debug info set to 0, and a
separate target directory. Short diagnostics avoided a compiler panic
in the warning renderer. The test runs used a network namespace without
external interfaces. To reproduce the baseline, apply
only the new test functions to the base and run the filtered Cargo command.

```sh
p=research/work-items/RE-010-i11358-sub-account-ust
python3 -B "$p/verify.py"
cargo +1.95.0 test --offline --locked --message-format short --manifest-path src/hl-node/Cargo.toml --lib sub_account_creation_
python3 -B tools/run_tests.py tests --only tests/test_sub_accounts_115.py tests/test_locus_ust_writers_115.py tests/test_action_dispatch_create_sub_account_115.py
sha256sum -c "$p/MANIFEST.sha256"
```
