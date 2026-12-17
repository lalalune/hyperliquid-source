# RE-012 #3927 · Peer key collection before queue append

Component node-runtime, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base d0c773f7b8d63540f65b9338e8232a40d1a49780. MIT Rust in
src/node115-peer-queue/selection.rs, Rust sysroot under MIT/Apache-2.0.
The existing logical decoder adapter still works on normalized slices.

## Evidence

Change types: non-ui

Proof of change: The prior queue model directly extended the destination.
The new borrowed ring/tree API reconstructs the temporary vector at image
VA [0x5acbae0,0x5acbde6). The call at 0x2cc6a03 writes the vector at
rsp+0x16b0 before two caller checks. On the selected continuation
0x2cc6a25 passes its pointer and pointer plus four times length to
0x2486360. See the [original path](../README.md) for the wire premises.

The iterator discriminant 2 selects two spans, consumed at stride 24
with a span swap on exhaustion. The other route calls 0x5135900.
Both the first-match and subsequent loops select the key at offset zero
using the boolean at row+16 or value+8. The empty result is (0,1,0).
0x5acbbe6 requests 16 bytes on first match and records four slots.
0x5acbd42 guards reserve with length equal to capacity. At 0x5acbd61
additional count, alignment and element size are 1,1,4. The reserve
body doubles capacity on this path and 0x5acbd66 reloads the pointer.
The scalar type is a layout hypothesis. Only valid bool inputs are covered.

Test results: Six tests pass in each profile, including 2048 ring cases
and eleven 600-row tree selections around growth boundaries. The default
ThinLTO import policy produced 1166 bytes. Limiting imports to 70
reproduced the out-of-line tree calls and a complete 774-byte symbol
in two object builds. This is an empirical compilation choice. 750/774
positions agree before placement, including four equal relocation bytes.
Seven actual PLT32/GOTPCREL relocations use S or GOT slot minus 4 minus P.
All 774 bytes agree after placement, no masks. Seven shifted destinations
and five instruction changes fail. No target code ran.

Runtime logs: [offline.log](offline.log) records both bodies, FDEs,
object relocations and controls. The tree binding comes from tree-next-link,
reserve from RE-002 sort-reverse-link, and the three GOT destinations
from RELATIVE records matched against named jemalloc and alloc builds.
The unwind PLT entry jumps through the imported symbol slot. Code VAs
map to file offsets by subtracting 4096 in these windows.

## Reproduce

From repository root with Rust 1.95.0 and cached dependencies of the
existing rsc_c_sort1 Cargo.lock for tikv-jemallocator 0.6.0. The probe
builds objects only. Its other vector layouts keep reserve generic.

```sh
p=research/work-items/RE-012-node115-peer-response-queue/selection
bash "$p/build.sh" work/sel3927
python3 "$p/check.py" work/sel3927 >work/sc.log
diff "$p/offline.log" work/sc.log
cmp "$p/linked.hex" work/sel3927/linked.hex
cargo test --locked --offline --manifest-path src/node115-peer-queue/Cargo.toml
cargo test --locked --offline --release --manifest-path src/node115-peer-queue/Cargo.toml
```

## Controller and limits

Propose node115-peer-collect-5acbae0 as one shared rust-alloc specialization,
linked.hex encoding hex offset 0 length 774, relocations null, evidence
offline.log, both body hashes
`33b25d2b8c9d4b8909e8b5bc4205275ef051e0f62579b740750c3d43f873abac`.
No gate requested. Panic tables, external unwinding, original source types,
full caller and ELF remain open. Next resolve the caller's alternate branch
at 0x2cc6c2a before assuming every collected vector reaches append.
