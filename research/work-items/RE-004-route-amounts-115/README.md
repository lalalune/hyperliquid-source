# RE-004 #3908 · Signed fee routes and the bounded counter

Assets, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 783c219106 plus the position-ratio packet in this lane.
The [residual ledger](../RE-001-node115-fde-residual-ledger-s3/residual.tsv)
assigns ELF VA [0x4479590, 0x4479a1e) to assets. The
[overlap table](../RE-001-node115-function-owners/double-claims.tsv)
also lists exchange and node-runtime leads. Count this FDE once.
The [exchange distributor study](../RE-010-node115-exchange-perp-distribution/)
provides the behavioral comparison and names for the inferred fields.

## Reproduce

Run from the root with Linux x86-64 rustc 1.95.0 and the authenticated
image. The numeric helper is built as an rlib. No Cargo dependencies are
needed. The cdylib build emits comparison objects only. The seven tests
run separately with a thread-local recorder for the two external effects.

```sh
p=research/work-items/RE-004-route-amounts-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/replay.sh"
objdump -d -Mintel --start-address=0x4479590 --stop-address=0x4479a1e artifacts/node/115/hl-node
```

[offline.log](offline.log) includes tool versions, source hashes, tests
and two independent object checks. [replay.sh](replay.sh) gives all flags.
The raw unlinked function is in [bodies.bin](bodies.bin). See
[records.json](records.json) for target bytes, placements and unwind data.

## Observations

0x4486584 in 0x44859a0 calls through 0x64e7918. The signed sum saturates.
With a present mode at +0x378 and both inputs nonnegative, 0x44795f2 tests
bit zero of the config tag at +0x99, selecting +0x9a or +0x70. The first
credit at 0x4479617 uses the first input. The mode is read again on
return. With a stable present mode, all-fe receives the second input or
the sum if the first payment was skipped.

In the absent mode, tracker +0x98 supplies the remainder address. The
map at +0x48 yields 20-byte addresses and binary64 rates via wrapped
32-byte records or 0x37c7260. The initial routed amount is converted
once. Each payment scales that amount independently. Nonfinite products
give zero. The signed, truncated and clamped payment is subtracted
with saturation before 0x4479846. Zero payments still call the credit
helper. At 0x44798d3 the remainder may be negative.

At 0x44798e5 state +0x4e0 scales the initial sum even after split
payments. A converted signed minimum reaches the negation panic via
0x4479a11 after credit calls. Otherwise the delta is bounded by
±92233720368547758 before saturating addition at tracker +0x178.
The initial sum and route subtraction share the overflow location
`l1/src/qtys/impl_ntl.rs` line 70. The counter uses
`l1/src/qtys/mod.rs` line 834. Both call 0x4524e40 via 0x64e4ea8.

## Implementation and comparison

[credit.rs](credit.rs) uses the iterator wrapper from
[position-ratio](../RE-004-position-ratio-115/) and a lazy recipient
fallback. Borrowing the option emitted CMP 0 in place of TEST 1.
An earlier build matched outside relocation fields but aliased the sum
and counter diagnostic symbol. The retained build shares the reporter
site for the two quantity operations and separates the counter.
[check_dist.py](check_dist.py) rejects conflicting symbol assignments,
checks source location records on the target and compares constant bytes.

1075/1166 bytes agree raw. All 23 four-byte PC32, PLT32 or GOTPCREL
operands have addend −4. Placement at observed destinations yields all
1166 bytes. The full STT_FUNC and target .text FDE agree in size.
CIE and CFI agree outside FDE link fields and neither side has an LSDA.
Only one same-size FDE matches under the masks. All 1166 byte flips and
23 destination shifts failed. Tests cover layout, split and rebate cases,
repeated recipients, both map representations, nonfinite rates, rounded
extremes, overflow order and the stop after payments.

## Remaining gaps

Mode is a niche projection. Unread bytes and the map conversion policy
remain unknown. The six-byte credit and five-byte iterator forwarders
stand in for 964 and 532 target bytes. The reporter, panic, actual
diagnostic payloads in the rebuild, helper linkage and whole ELF remain
open. No vtable operand in this body. No gate requested. The companion
RE-004-account-credits-115 packet compares 0x4477930 separately,
including the key copies before hashing and both membership probes.


## Review fix, 2026-12-23 (assets lead)

Node 115 loads `l1/src/qtys/impl_ntl.rs:70:1` at the add and sub alerts (operands +797 and +1098) and
`l1/src/qtys/mod.rs:834:1` at the accumulated-total alert (+1132) of 0x4479590; both are macro invocation sites.
The harness had both `report(0, Location::caller())` calls in `credit.rs`. They now come from `overflow_alert!`
invocations at those lines and columns (`[path]` modules `l1/src/qtys/mod.rs` and `impl_ntl.rs`; names provisional);
the arithmetic stays at the call sites. `replay.sh` passes `--remap-path-prefix PACKET/l1=l1`. In the built object the
three operands resolve to impl_ntl.rs:70:1, impl_ntl.rs:70:1 and mod.rs:834:1, as in #115. bodies.bin is unchanged;
records.json changed only in anon constant indices. `tools/panic_locations_115.py` reports 0 first-party Locations
without harness code.
