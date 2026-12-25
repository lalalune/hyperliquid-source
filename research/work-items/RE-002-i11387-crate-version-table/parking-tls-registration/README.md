# RE-002 #11387 · Which TLS destructor do wait and lock register?

Foundation, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 5ea073723c5f142f9a4feae552d2e4d308486b9a. Only this packet changes.

## Evidence

The [existing link](../../RE-002-node115-parking-lot-link/README.md)
placed these functions with parking_lot 0.12.5. The [split experiment](../parking-split-cgu/README.md)
placed two caller fields using the same target address. The new
[offline log](offline.log) checks that each 0.12.3 probe actually calls
one shared symbol from both functions, then follows the function pointer
through its address load to the destructor body and shared counter.

ELF VA 0x5bb4be7 and 0x5bb5cd8 call 0x5bb5130. The initializer
can call ThreadData::new at 0x5bb5187. It loads 0x5bb5200 into rsi
at 0x5bb51cc before calling through 0x64e0510 to 0x5ca0d20.
The linked Rust symbol identifies Linux destructor registration.
The destructor reads the old byte at +40, writes 2 and decrements
the shared 64-bit count only for old state 1. The initializer also
decrements on replacing state 1. Both use slot 0x64ec168 resolving
to 0x64fff20, distinct from the adjacent table pointer.

## Implementation and comparison

For each core release 0.9.10 and 0.9.12, the full 206-byte initializer
matches 186 bytes raw and all 206 after seven signed S-4-P fields.
The destructor matches 21/24 raw and 24/24 with one GOT field. No
masks. Endpoint and field flips reject. Probe and target agree on
the panic message at 0x93fd39 (40 bytes), file location at 0x64bd420
(24 bytes before loading, line 98 column 36) and the 95-byte sysroot
path at 0x43edd6. The two RELATIVE addends are followed separately.
One-byte shifts of each data slice reject.

## Reproduce

From repository root complete the split experiment through both
builds, with its FDE index, licensed dependencies and offline cache.
Same Rust 1.95.0 ThinLTO cdylib and jemalloc settings. Static only.

```sh
set -e
q=research/work-items/RE-002-i11387-crate-version-table/parking-tls-registration
w=work/i11387split
bash "$q/replay.sh" "$w" >"$w/tls-final"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

## Results and limitations

Both runs are retained. Log comparison ignores symbol suffixes and
the probe path VA only. For core 0.9.12 this address changed from
0xbd95 to 0xbd3e with identical path contents. Neither release is
eliminated. Keep node115-w2-thinlto-5bb5130 and node115-parking-lot-5bb5200.
No additional registry bytes or gate. Next compare the registration
function and its platform imports. Dispatch at runtime, panic helper
identity and whole-ELF equivalence remain open.
