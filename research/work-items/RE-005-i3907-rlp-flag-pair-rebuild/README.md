# RE-005 · The last unregistered RLP reader in the #115 serialization inventory

[Issue #3907](https://github.com/lalalune/hyperliquid-source/issues/3907) asks
which functions belong to the serialization fork. At
`c1313ffac96a03512bed4bfc45b00637b86548a8` the [serialization inventory](../RE-005-node115-serialization-mapped-inventory/inventory.tsv)
has one remaining unregistered entry, `0x298f160`. Its only original
attribution was a reference in the [flag-pair model](../../../src/node115-rlp-flag-pair/lib.rs).
Can published Alloy code account for this reader and the typed transactions
that reach it?

**Yes, for the compared functions.** Five new complete functions contribute
5,964 bytes to `vendored-crates`, allocated to `foundation` like the
[related Alloy comparisons](../RE-002-i3929-alloy-rlp-vendor-census/README.md).
The serialization table loses one unmatched inventory lead. No first-party
bytes or acceptance gates are added. This resolves the listed lead without
asserting that the inventory contains every codec.

Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All coordinates below are ELF virtual addresses, ends exclusive. The
capture is read as data. Only newly built Rust and tests run offline.

## Compiler comparison

| Function | VA interval | Raw equal | Equal outside relocations | Placed equal |
| --- | --- | ---: | ---: | ---: |
| Boolean + two U256 fields | `0x298f160..0x298f422` | 692 | 690/690 | 706/706 |
| EIP-1559 signed list | `0x2987130..0x29875dc` | 1,151 | 1,148/1,148 | 1,196/1,196 |
| EIP-4844 signed list | `0x29875e0..0x29879f6` | 998 | 994/994 | 1,046/1,046 |
| EIP-2930 signed list | `0x2987a00..0x2987e8e` | 1,121 | 1,118/1,118 | 1,166/1,166 |
| EIP-2930 fields | `0x142f360..0x142fa9a` | 1,801 | 1,790/1,790 | 1,850/1,850 |
| **Five new** | | **5,763** | **5,740/5,740** | **5,964/5,964** |

[records.json](records.json) retains the zero-field compiler sections,
their digests, FDE addresses, CIEs, CFA programs, exception sites, symbol
bindings and the three previously registered controls. The EIP-7702 caller
at `0x2986c90`, the U256 decoder at `0x2a00700` and the 715-byte alternative
at `0x4f01af0` receive no new credit. All eight comparisons require equal
ranges, CIEs, CFA programs, personalities, LSDAs and type references through
[the repository comparator](../../../tools/unwind_compare_115.py).

## What the calls establish

- The [earlier flag and two-word analysis](../RE-005-node115-rlp-flag-pair/README.md)
  identified four calls to the reader at `0x2986efd`, `0x298737d`,
  `0x29877f5` and `0x2987c3d`. The typed field decoders behind the GOT
  slots are respectively EIP-7702 (`0x64df8a0 → 0x1427e80`), EIP-1559
  (`0x64df908 → 0x142d0c0`), EIP-4844 (`0x64df8f0 → 0x142a8b0`) and
  EIP-2930 (`0x64df928 → 0x142f360`). Each type also appears in its
  cleanup symbol. The EIP-2930 fields have their own previously unregistered
  body, including the access-list and input-byte reads.
- [pair.rs](pair.rs) supplies a boolean closure to
  `alloy_primitives::Signature::decode_rlp_vrs`. It reproduces the 706-byte
  body. Calls at `0x298f1c1` and `0x298f1e7` both reach the registered
  `ruint` U256 reader at `0x2a00700`. The remaining two relocations name
  the `memcpy` import slot and the entire 34-byte bool diagnostic at
  `0x602150`. Successful reads leave two little-endian limb arrays and the
  parity flag. A flag byte of 2 at output +64 represents an error.
- [transactions.rs](transactions.rs) keeps all four typed readers out of
  line. The compiler emits a **different, 715-byte** specialization of
  `decode_rlp_vrs` in this build. It matches `0x4f01af0`, with scalar calls
  to `0x4fb3340` and the diagnostic at `0x9199e2`. Its extra return-pointer
  moves are absent from the 706-byte reader. At the four observed calls
  the callers read the result from the stack. The success path overwrites
  RAX and the error path calls cleanup before using a return register.
  We compare the observed destination with the **separately compiled**
  706-byte reader. The two builds do not produce one matching linked image.

[verify.py](verify.py) resolves 56 four-byte fields in the new functions.
It uses only actual compiler relocations with zero initial fields and
addend −4. Placement writes `S + A - P` at each field VA P, with S the
declared code, constant, GOT or PLT address. It checks the complete result,
including cold paths, against the signed artifact. [placed.bin](placed.bin)
contains the five placed compiler sections in table order. No masked
bytes, padding or extracted target code enter this file.

The verifier checks the GOT relative addends, `memcpy` GLOB_DAT entry and
`_Unwind_Resume` PLT jump and JUMP_SLOT. It checks Rust panic locations
by crate-relative path, line and column, accounting for the different
absolute source roots. These are `alloy-consensus/src/transaction/rlp.rs`
160:12 and 163:22 and `ruint/src/bytes.rs` 257:13 and 259:13.

## Reproduce

From the repository root, after the normal setup, fetch the locked
dependencies once if the local Cargo cache lacks them. Builds use rustc
1.95.0, edition 2021, release optimization, overflow checks, ThinLTO and
16 dependency codegen units. The transaction probe uses four local units
and the pair probe one. The exact compiler commands are in `build()`.

```sh
p=research/work-items/RE-005-i3907-rlp-flag-pair-rebuild
cargo +1.95.0 fetch --locked --manifest-path "$p/Cargo.toml"
python3 -B -u "$p/verify.py" --twice
python3 -B tools/run_tests.py tests --only test_rlp_flag_pair_rebuild_115.py
cargo +1.95.0 test --offline --locked --manifest-path src/node115-rlp-flag-pair/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline results](offline.log) include two fresh builds in `work/`.
The pair driver checks the 20 [frozen predictions](../RE-005-node115-rlp-flag-pair/predictions.tsv)
and every two-byte suffix at each of the three field starts against
the earlier model (196,608 cases), comparing values, first error and
unconsumed input. The transaction tests check 36 synthetic lists, including
the short and long declared sizes and failures before the final size check.
[Negative controls](../../../tests/test_rlp_flag_pair_rebuild_115.py)
change object code, relocations, a callee symbol, a diagnostic, a panic
location, the frame range and a cleanup call in memory.

### Replaying the same comparison on another builder

[The first hosted run](https://github.com/lalalune/hyperliquid-source/actions/runs/50555493578/job/155993863665)
matched the placed bytes but failed the JSON comparison. The U256 decoder
in the pair object ended in `17hfd15b8917d737a1aE` on that runner and
`17he81823e6d2cfc987E` in the recorded build. Changing only the pair
build's crate metadata reproduced that difference locally.

The recorded report retains the original symbols. Within a build, all
ELF and call checks still use complete names. For the cross-build check
only, `verify_record` matches the full legacy Rust name before its final
`17h` + 16 lowercase hex digits + `E`. The mapping must be one-to-one
across all rows. Two references to one symbol must stay together and
the two U256 instantiations must stay distinct. Everything else, including
the complete object bytes, relocation tuples, data and unwind evidence,
must reproduce exactly. The two fresh builds still compare directly.
Run the tests above for the runner spelling, a split, a collision and
the other negative controls. See [replay results](replay.log).

## Attribution and limits

[Cargo.lock](Cargo.lock) uses the pins of the [withdrawals build](../RE-002-i3929-p01-alloy-withdrawals-root/README.md)
for the dependencies it shares. New harness and analysis code use MIT.
Alloy consensus 2.1.1, primitives 1.6.1 and RLP 0.3.16 retain MIT OR
Apache-2.0 terms, and ruint 1.20.0 and bytes 1.11.1 retain MIT terms.
These are reproducible source choices. Other versions can share bodies.

The comparison ends at the reported bindings. It does not establish
dynamic library resolution, the receiver of each indirect `+0x20`
cleanup call, every helper's data closure, or live behavior. No signing,
key material, network operations or validation of signatures are involved.
Next, identify the concrete byte-buffer vtables used on those cleanup
paths and compare their function slots.
