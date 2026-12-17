# RE-011 #3918 · slot replacement under pressure

Component evm, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base e5f9efc95993b65e8ee305029f798630152cd2f8. MIT. Static target only.

## Reproduce

From repository root with work/ and cached Cargo.lock inputs, Rust 1.95.0,
Python 3.12 and binutils 2.42 (versions in offline.log).

```sh
d=research/work-items/RE-011-node115-transient-rollback-branches/inner-rehash-i3918
m=src/node115-transient-rollback-branches/physical/Cargo.toml
python3 "$d/replay.py" | sed 's/[[:space:]]*$//' > work/slot-rehash.log
cmp work/slot-rehash.log "$d/offline.log"
tail -1 work/slot-rehash.log | cmp - "$d/body.json"
cargo test --release --locked --offline --manifest-path "$m"
cargo fmt --manifest-path "$m" --check
cargo clippy --offline --locked --all-targets --manifest-path "$m" -- -D warnings
```

## Evidence

Before, inner-insert-i3918 resolved insertion to the reserve GOT slot,
and RE-002-node115-hashbrown-revm-context-link paired dependency callbacks.
Here the caller determines the callback without proximity. ELF text VA
minus 4096 gives file offsets. At 0x5be2010 zero remaining growth jumps
before probing to 0x5be21e3. ESI=1 enters reserve via 0x64ec280. In
[0x5be12a0,0x5be16db) the half-capacity JBE selects the LEA at 0x5be132a
and call at 0x5be1338 with ECX zero. The shared in-place routine spills
RDX and calls it at 0x5be0db9. Growth calls the same slot writer directly
at 0x5be151a. Target disassembly, FDEs and RELATIVE records in offline.log.

## Implementation and comparison

Two clean object builds of the physical Rust crate as a binary with entry.rs
force internal linkage via one codegen unit. Only temporary copies disable
hashbrown inline-more and outline Lanes::hash to retain the call. No target
execution or byte edits. Follow restore_slot +0x19b to reserve, then PC32
+0x93 to the closure. Its two relocations also occur in reserve at +0x229
and +0x242. The full FDE [0x5be1ba0,0x5be1c1c) matches 119/124 raw and
124/124 after placement with no masks. body.json gives the compiler bytes,
labels, offsets and hashes. Wrong seed slot, address writer, two length
changes and 124 single-bit substitutions fail. Count once as hashbrown
0.17.2 dependency with RE-002. No new first-party credit.

## Results and limitations

tests.log covers the default library. New slot_reserve.rs drives insert,
erase and replacement via tag 10 on one 28-key cluster. At 13 survivors
the request reaches 14 and reuses storage. At 14 or 28 survivors it grows
to capacity 56 even on a hit. All 28 outcomes checked per case. Capacity
is inferred from the branch and bucket arithmetic. No allocator tracing.
This comparison configuration loses the prior 603-byte insertion match
(618 bytes), emits 969/1083 reserve and 198/188 writer extents. Default
sources unchanged. No gate or whole-binary claim. Next isolate the shared
in-place caller and its no-drop vs drop callback contract.
