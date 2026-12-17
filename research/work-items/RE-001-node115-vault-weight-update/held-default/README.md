# RE-010 #3925 vaults — held balance fallback

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on base 0ab076917e40e223826376daaf79b4df8e6b8a5b.

## Evidence

Change types: non-ui

Proof of change: The second lookup previously required an external default
store. HeldFallback::default in src/node115-vault-weight-update/amount.rs
now constructs the 80-byte value and supplies an empty balances store whose
key-zero amount is zero. The second header is represented by an empty
AmountStore<0> for initialization only. Its element type and the two
trailing words' meanings remain unknown.

Runtime logs: offline.log shows ELF VAs and bytes. In 0x44a9430 the
state check at 0x44a94cf precedes the conditional selection at 0x44a94e7.
Cold path 0x44a971f passes the address of a pointer to 0x64fd958 and
vtable 0x6476b20 to the once service via 0x64df9f0. At 0x5c87e44
the service uses +32, resolving through 0x6476b40 to 0x3c4c590.
The normal callback takes the pointer, invokes its first word at
0x3c4c5b0 and replaces it with five 16-byte blocks. RELATIVE at
0x64fd958 identifies the initial function. Initial state at +80 is 3.

Test results: Controller registration candidate [0x3d25c00,0x3d25c32)
is one complete FDE, 50/50 raw bytes twice, zero masks, no calls or
object relocations. Setting +72 to one gives a different 62-byte body.
All 50 single-byte bit flips rejected. tests.log records both 11-test
runs and input hashes. No captured execution or full gate claim.

## Reproduce

From root with tests.log toolchain and unchanged lock, run

```sh
s=src/node115-vault-weight-update
d=research/work-items/RE-001-node115-vault-weight-update/held-default
python3 -B "$d/replay.py" | sed 's/ *$//' | diff - "$d/offline.log"
cargo test --offline --locked --manifest-path "$s/Cargo.toml"
cargo test --offline --locked --release --manifest-path "$s/Cargo.toml"
sha256sum -c "$d/MANIFEST.sha256"
```

Replay uses rustc --edition=2021 -O --crate-type=lib --emit=obj lib.rs
in fresh directories, readelf -Ws/-WS and objcopy --dump-section.
Only the constructor is compared. Once synchronization, poisoning,
and map lookup remain outside the comparison. Next check the base
cell constructor reached from the first lookup.
