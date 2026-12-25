# RE-001 #3929 · EVM journal and hexadecimal serializers, bytes 1.11.1

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Foundation
allocation, dependency vendored-crates. Static comparison only.

Two crates are built. [evm](evm/) is the
[account drop harness](../RE-020-i3924-evmstate-account-drops/) (revm 41.0.0) with bytes 1.11.1
instead of 1.12.2 and five more database types. [hex](hex/Cargo.toml) is the manifest of the
[alloy hexadecimal harness](../RE-002-i11389-p18-alloy-hex14/) with bytes 1.11.1. Its sources are
used unchanged.

## Observations

<!-- table -->
10 whole FDEs, 9,225 bytes. All 8,633 bytes outside 148 four-byte
relocation fields are equal and 8,674 are raw equal. 10 unwind records are
equal.

| FDE | Bytes | Compiled function | Build | Unwind |
| --- | ---: | --- | --- | --- |
| 0x2970750 | 1,883 | `revm_context::journal::inner::JournalInner<ENTRY>::transfer_loaded` | evm2 | equal |
| 0x29712c0 | 548 | `revm_context::journal::inner::JournalInner<ENTRY>::set_code_with_hash` | evm2 | equal |
| 0x2971890 | 1,381 | `revm_context::journal::inner::JournalInner<ENTRY>::create_account_checkpoint` | evm2 | equal |
| 0x298be50 | 868 | `alloy_primitives::bits::serde::<impl serde_core::ser::Serialize for alloy_primitives::bits::fixed::FixedBytes<_>>::serialize` | hex16 | equal |
| 0x3d3fc90 | 868 | `alloy_primitives::bits::serde::<impl serde_core::ser::Serialize for alloy_primitives::bits::fixed::FixedBytes<_>>::serialize` | hex16 | equal |
| 0x3efa580 | 577 | `<alloy_primitives::bytes_::serde::<impl serde_core::de::Deserialize for alloy_primitives::bytes_::Bytes>::deserialize::BytesVisitor as serde_core::de::Visitor>::visit_seq` | hex16 | equal |
| 0x43549d0 | 744 | `core::ptr::drop_in_place<revm_context::journal::inner::JournalInner<revm_context_interface::journaled_state::entry::JournalEntry>>` | evm16 | equal |
| 0x4e2ecb0 | 868 | `alloy_primitives::bits::serde::<impl serde_core::ser::Serialize for alloy_primitives::bits::fixed::FixedBytes<_>>::serialize` | hex16 | equal |
| 0x4f2e5c0 | 744 | `core::ptr::drop_in_place<revm_context::journal::inner::JournalInner<revm_context_interface::journaled_state::entry::JournalEntry>>` | evm2 | equal |
| 0x5626800 | 744 | `core::ptr::drop_in_place<revm_context::journal::inner::JournalInner<revm_context_interface::journaled_state::entry::JournalEntry>>` | evm2 | equal |
<!-- table -->

[offline.log](offline.log) and [census.json](census.json) resolve every operand on
both sides. A called function is marked "equal compiled body" when the same build's
body of that symbol equals the FDE at the called address outside its fields. Those marked
"other function" are listed with symbol, address and size only.

Version of bytes: a `Bytes` is dropped through its table with a pointer to its data field.
The three `JournalInner` drops form that address with `lea rdi, [r12 + 0x30]`. Version 1.12.2
loads the field instead, `mov rdi, [r12 + 0x30]`, and differs in 7 bytes. Version 1.11.1 is
equal. This excludes 1.12.2 for these three. 1.12.1 and older versions than 1.11.1 were not built.

The three 868-byte `FixedBytes` serializers are equal with either version. They need 16
codegen units. The committed harness uses 64.

The account table has entries of 0xa8 bytes. 0x43549d0 drops the entry from its start, as the
16-unit build does. 0x4f2e5c0 and 0x5626800 drop only the account, 0x18 bytes in, as the 2-unit
build does.

## Inferences and limits

Several database types are needed so that `transfer_loaded`, `set_code_with_hash` and
`create_account_checkpoint` stay functions of their own. The database types are models. The
settings are probe choices and do not give the unit counts of the node's crates. Labels carry
the types of the probes, and a function with the same body for another type would fit as well.
Operand addresses are read from #115. No link was attempted. No gate change.

Not matched: 0x4f00c30 (726 bytes), `Context::sstore_skip_cold_load`. The code is equal except
for nine or ten displacement bytes. The journal fields lie 24 bytes lower in the node (0x288, 0x2e0,
0x338, 0x390 and 0x398). Owned and borrowed databases without an error type give the higher
offsets. A smaller block, transaction or error type is a possible cause and was not tested.

## Reproduce

Linux x86-64, rustc 1.95.0, Python 3.12, cached locked crates.

    p=research/work-items/RE-001-node115-bytes-1111
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    w=$(mktemp -d work/bytes-1111.XXXXXXXX)
    for d in a b; do bash "$p/build.sh" "$w/$d"; done
    python3 -B "$p/census.py" "$w/a" "$w/b" > "$w/log"
    diff -u "$p/offline.log" "$w/log"
    python3 -B tools/byte_window_overlaps.py

Initial capture adds `--write`, then `--register`, then `make catalogue`.

Controls inside [census.py](census.py): flipping a bit of any byte outside the
fields fails the comparison, flipping one inside a field moves the operand, and
an FDE range shortened by one byte fails. A constant, location line, jump table
entry, import name or `_Unwind_Resume` address that differs is an error.
