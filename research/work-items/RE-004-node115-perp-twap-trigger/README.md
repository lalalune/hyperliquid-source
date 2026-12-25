# RE-004 #3908 · Perpetual TWAP views at 0x2a81140 and 0x2a81a70

Assets, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 375aeb7a680b955d7e2fa2a18e270c2dd7e7dec9. Independent MIT Rust probe.
The [cancel path](../RE-010-twap-cancel-path-115/README.md) identifies
the route. This packet compares both perpetual conversions and their
invalid-metadata paths to clean builds. The running analysis extends the
trigger model on base 2508a081da15d73bc142b6fc205d9de286af2fca.

## Reproduce

At repository root on Linux x86-64 with rustc and Cargo 1.95.0, Capstone
5.0.7 and pyelftools 0.33. Use fresh names below work/. The supplied
lockfile pins the allocator and its build dependencies. The bin driver
retains the conversion during ThinLTO. Neither linked executable is run.

```sh
p=research/work-items/RE-004-node115-perp-twap-trigger
bash "$p/check.sh" perp-views-a
bash "$p/check.sh" perp-views-b
python3 -B "$p/boundaries.py"
cargo +1.95.0 fmt --manifest-path "$p/harness/Cargo.toml" --check
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

All addresses are ELF VAs. The target FDE spans [0x2a81140, 0x2a81545).
An E8 scan of .text followed by decoding each enclosing FDE from its
start found calls at 0x229e0c4, 0x2c2f3b2, 0x2d32fc1 and 0x2d3605e.
The source STT_FUNC, .text.trigger, and relocated FDE range all span
1,029 bytes. See [census.json](census.json) for the four caller intervals,
234 instruction boundaries counted, 20 internal branches, every difference
offset, resolved references, frame bytes and exception ranges.

The output is in rdi, state in rsi and metadata in rdx. The role names
below are inferred from the call path, layouts and constants.

* The index at state +16 splits at 10,000. The quotient must equal
  metadata +80 and the remainder must be below +16. The row address
  uses +8 and stride 32. At 0x2a811f4 the name length is read from
  row +16. A nonempty name allocates its exact length through 0x64df480
  and copies from row +8 through 0x64df508. The output header at +16
  has capacity equal to length, including for empty names.
* For a missing row and nonzero lots the first unwrap at 0x2a812dd
  fails. Zero lots skip that read. The call at 0x2a81320 then rounds
  seconds times 1,000, and the price path still fails at 0x2a814fc.
  Both reference l1/src/perp_meta.rs:163:38. Even a zero limit needs
  the trigger price. Row +29 above six reaches the subtraction panic
  at 0x2a8150b with perp_meta.rs:287:28.
* The size divisor uses the row byte directly at 0x60d448. The price
  divisor at 0x5ed748 uses six minus that byte. Both tables match all
  2,048 compiled bytes. Output +40 holds the scaled trigger, +56 the
  size, +80 whole minutes and +96 the 20 user bytes. Nonfinite rounded
  durations become zero. Finite values clamp before division by 60,000.

## Implementation and comparison

The first single-module implementation emitted 1,062 bytes. Sharing a
required-row accessor reduced it to 1,037. Moving that accessor to its
own module produced 1,029 bytes with a remaining comparison against six
and a strict unsigned branch. Isolating the price conversion in a second
module gave the observed comparison against seven and inclusive branch.
The codegen split is a reproducibility choice. Original crate boundaries
are unknown.

Two clean builds agree on [bodies.bin](bodies.bin), the unchanged
compiler section, and on the census. 937/1,029 positions match raw.
The 23 four-byte PC32, GOTPCREL and PLT32 operands with addend -4
account for all 92 differences. The checker requires each field to
end the corresponding instruction, checks the object symbol role and
target referent, and separately applies the recorded destinations to
a scratch copy. This reproduces every byte. All 1,029 one-bit controls
including masked positions fail placement. Truncation also fails.

The LSDA matches all 32 bytes. The two protected ranges enter cleanup
at instruction 225 (0x2a81523), which conditionally deallocates the
name and resumes unwinding. The CFI instructions match. The comparator permits up to four
extra trailing zero bytes in the object FDE. CIE personality and FDE pointers
are checked by role or excluded from raw equality.

[offline.log](offline.log) records the results. Static interpretation of
the target against independent output expectations reaches 222/234
instructions in 622 cases. These exercise all 256 precision bytes,
quotient and remainder boundaries through u64::MAX, empty and nonempty
names, allocation failure, rounding, saturation, flags, inactive payload,
padding and an eight-byte canary. Panic and allocation hooks check call
arguments. The round helper is interpreted from the target. The 12
unreached instructions include cleanup and post-panic code.

## Running conversion at 0x2a81a70

The other route-0 record in the cancel packet is the complete FDE
[0x2a81a70, 0x2a81f22). Direct calls at 0x229dbe6, 0x2c2f30c, 0x2d2dac4,
0x2d2fd9b and 0x2d32fa7 pass the state in rsi. The probe uses the
[spot state layout](../RE-004-node115-spot-twap-view-units/README.md)
with the perpetual metadata accessors. These names are inferred.

* State +8 and +48 convert independently through the size table.
  If either quantity is nonzero, a missing row reaches 0x2a81c32.
  When both are zero the code can return an empty key even with no
  matching row. A nonzero limit still requires a row at 0x2a81edb
  and a precision at most six at 0x2a81eea. A zero limit allows all
  256 precisions. The inactive payload at output +8 retains rounded ms.
* The unsigned word at state +56 converts to f64 then divides by
  1,000,000 at 0x2a81e17 using 0x4599a0. The spot divisor of 100,000,000
  would give 0.01234567 for 1234567 where this path produces 1.234567.
  A negative control redirects the divisor to 0x458cd0 and checks that
  the wrong result is rejected at +72. The output stores this value at +72 and writes 2 at +48 for no trigger.
  State +84 supplies the 20 user bytes. The remaining state between
  notional and user is opaque.

[running.json](running.json) retains the 1,192 compiler bytes, hashes,
raw equal-position count (935), 29 reference bindings, all 26 branch
edges and both unwind records. The target is 1,202 bytes. No alignment,
padding, mask or registration is used to claim equality. The diagnostic
instruction map covers all 264 target and 262 object instructions with
two differences in scheduling and sharing (zero-based indices).

1. Target 109–110 and 238–239 each zero and spill the size at rsp+48.
   The object does this once at 107–108 before testing executed lots.
   Incoming branches to that block still enter at 107.
2. Target 193–199 convert notional before 200–202 start the minutes
   quotient. The object schedules the independent integer group first.

Other instruction bytes are checked directly outside branch displacements
and object relocations. The five LSDA ranges correspond after accounting
for the two fewer instructions. Both cleanups free the key when necessary
and resume unwinding. The CFI advance to the first pop tracks the shorter
epilogue offset. Linked personality binding remains open.

The same 3,000 cases check both streams against the output model, including
the eight-byte canary, panic sites and allocator arguments. The object
interpreter receives a scratch copy with its own relocations placed at
the observed destinations. The instruction map never edits that copy.
Each stream returns 2,392 results, 498 precision panics, 70 missing-row
panics and 40 allocation failures. Coverage is 252/264 and 250/262.
The interpreter stops at the failure hooks before the unwinder.

## Remaining scope

One relocation-qualified trigger, one unmatched running body and zero
raw-equal bodies. No twin credit,
component denominator or gate change. The allocator, memcpy binding at
runtime, round implementation, panic helpers, personality and unwind
runtime remain outside this source comparison. Panic source locations
now agree (see below). No vtable operand occurs locally. Check the caller at 0x2d32de0
next for transfer of the owned name into the event. Full metadata layout,
linked data placement and whole-ELF identity remain open.

## Panic locations (2026-12-23)

Node 115 loads two Location records here: l1/src/perp_meta.rs:163:38 (asset lookup unwrap) and
l1/src/perp_meta.rs:287:28 (the 6 - sz_decimals subtraction). The harness crate root is now
harness/l1/src/lib.rs ([lib] path in Cargo.toml), and the rows and prices modules sit in
harness/l1/src/perp_meta.rs on those lines and columns (set by padding; the other lines of that node
file are not recovered). bodies.bin is unchanged. census.json and running.json were regenerated with
--generate: only the source_location triples (now [19, 163, 38] and [19, 287, 28]) and LLVM anon symbol
names changed, the metrics are the same (937 raw-equal bytes, 0 differences outside relocations; running
body 935 raw-equal positions). tools/panic_locations_115.py reports no location missing from harness code.
Log: offline.log, 2026-12-23 section.
