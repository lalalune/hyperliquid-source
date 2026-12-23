# RE-012 #3927 | What does cancellation unlink in the gossip receive path?

Node-runtime, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Rebuilt at f443a1f783. ELF VAs, ends exclusive. Static comparison of
the outer future destructor at [0x5a5b020,0x5a5b134). It is a set C
private callee in the [component inventory](../RE-012-node115-node-runtime-function-inventory/inventory.tsv).
No change to the identity gate.

## Evidence

The poll [0x5a82670,0x5a89535) calls this destructor once at 0x5a892d3
after writing 2 through a saved state pointer and loading the argument from
rsp+0x28. [The replay](census.py) checks this edge and the unique full
callee FDE. Both tags at offsets +0x58 and +0x48 must be 3 for cleanup.
The +0x40 flag guards the lock and is tested again after acquisition.
The two links at +0x30 and +0x38 are spliced out under that lock.
Boundary cases compare the waiter at +0x20 against the shared endpoints
at +0x40 and +0x48. The lock byte is at shared +0x28. After unlocking,
a non-null table at +0x20 dispatches through its +0x18 slot with the
word at +0x28. The pad at +0xf4 also tests this table before resuming.

| Four-byte field offset | Object relocation, addend −4 | #115 destination |
| ---: | --- | --- |
| 222 | GOTPCREL RawMutex::lock_slow | 0x64e01f8 → 0x5bb59d0 |
| 238 | GOTPCREL RawMutex::unlock_slow | 0x64e0f38 → 0x5bb5650 |
| 266 | PLT32 _Unwind_Resume | 0x63f0a50 → jump slot 0x64ee178 |
| 272 | GOTPCREL panic_in_cleanup | 0x64df4c0 → 0x1680cab |

Two builds produce identical objects. The unplaced [Rust symbol](bodies.bin)
agrees at 264/276 byte positions, including all 260 outside these four
fields. Placing the actual relocations gives 276/276. [Records](census.json)
retain the original target bytes, symbols, unwind rows, LSDA and negative
body. Decoded CFI and exception data agree. The verifier rejects one
low-bit mutation at each source byte, shifting each destination separately,
a one-byte extension and a one-byte truncation. With two input words consumed
before the await, the length stays 276 but twelve fixed displacements
change by eight, including the inner tag (+0x50 instead of +0x48).

## Interpretation and limits

At 0x5a86db9 the poll builds a wrapper at frame+0x1b0, saves that
address at rsp+0x28, and saves its +0x58 and +0x48 state addresses
at rsp+0x20 and rsp+0x18. The receiver reference from frame+0x178
is stored at wrapper offsets 0, 8 and 16. A dword from frame+0x1a0
is copied to wrapper offsets +0x50 and +0x54. The saved stack slots
have other uses elsewhere. These are selected blocks, without a
path-complete proof of reaching definitions.

The [model](src/lib.rs) retains the receiver and a four-byte context
across a Tokio broadcast receive. Tokio 1.53.1 with parking_lot 0.12.3
supplies the inlined waiter and mutex logic. This agrees with the
[earlier channel observations](../RE-012-node115-gossip-nv-channel/).
Only the combined outer wrapper is proposed for registration. No separate
credit for inlined library code. The dword comes from EBP at
0x5a860ec. The reconnect block references `forward_client_blocks`
at 0x93b9d4 and takes the address of frame+0x1a0 at 0x5a873ba.
It pairs a reference with 0x5829c20, which loads 0x5a2d200.
That formatter uses `Ip` at 0x93a200, also observed for root elements
in the [field study](../RE-012-node115-gossip-config-field-types/).
This suggests an IP context. The exact newtype and message remain
open. An earlier model retaining a
single u64 beside the receive also matched the destructor. It did
not explain the two dword stores. Retaining the new poll symbol
reproduces the +0x50 to +0x54 copy but outlines cleanup, leaving
a 22-byte drop. The verifier preserves that negative separately. The drop does not establish
the item type, original source or poll implementation. The offline unit
test checks waker ownership before polling and after cancellation, then
receives a fresh item. It tests only this Rust model.

The concrete waker table, slot implementation, out-of-line helpers,
final CIE and link layout remain open. The [worker study](../RE-012-node115-gossip-nv-worker/) traces peer selection. At 0x5a85e1c the poll takes frame+0x2a0 and at 0x5a85f26 loads EBP through that address. Next identify the waker table on the pending branch.

## Reproduce

Linux x86-64, rustc 1.95.0, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33.
[Build script](build.sh) selects locked offline release builds with overflow
checks and one codegen unit for the crate. The comparison reuses the
[placement checks](../RE-012-node115-node-time-lock-directory/listing/listing.py).
Run from the repository root. Neither captured binary runs.

```sh
p=research/work-items/RE-012-node115-gossip-waiter-drop
bash "$p/build.sh" work/first-wait
bash "$p/build.sh" work/second-wait
for opt in '' -O; do
    python3 -B $opt "$p/census.py" work/first-wait work/second-wait >work/replay-wait
    cmp "$p/offline.log" work/replay-wait
done
cargo +1.95.0 test --manifest-path "$p/Cargo.toml" --offline --locked --target-dir work/first-wait/target --lib --release -j4
python3 -B -m pytest -q tests/test_node_runtime_function_inventory_115.py tests/test_register_census_delta.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Compact results](offline.log) include both evidence hashes. Regenerate
with --write on the census command, then python3 -B "$p/register.py"
and make catalogue.
