# RE-011 #3922 · HTTP request cancellation at 0x2dfcbc0

Component evm-rpc, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 8601f56194 plus the [lookup cancellation packet](../RE-011-i3922-lookup-drop/).
Can the destructor in the [service table](../RE-011-i3922-router-captures/)
be compiled with the nested single and batch paths intact? One new
rust-core dependency window. No gate change.

## Reproduce

Run at the repository root on Linux x86-64. Python 3.12, Capstone 5,
pyelftools, GNU binutils and rustc 1.95.0. Only the optional locked
fetch needs network access. Neither the probe nor the node runs.

```sh
set -eu
p=research/work-items/RE-011-i3922-outer-cancel
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 fetch --locked --target x86_64-unknown-linux-gnu --manifest-path research/work-items/RE-011-i3922-evm-rpc-server-macro/Cargo.toml
python3 -B "$p/check_outer.py" >work/outer-check.log
cmp "$p/offline.log" work/outer-check.log
objdump -d -Mintel --start-address=0x2dfcbc0 --stop-address=0x2dfcefe artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2e3cb60 --stop-address=0x2e3d1c1 artifacts/node/115/hl-node
objdump -s --start-address=0x615d78 --stop-address=0x615d94 artifacts/node/115/hl-node
```

[check_outer.py](check_outer.py) builds the existing server-macro lock
offline, appends [outer.rs](outer.rs) to lookup.rs with a retained drop
root, and uses the router support rlib. Edition 2024, -O, overflow checks,
16 codegen units, ThinLTO, cold callsite threshold 60, save-temps and
linker=true. Use --write to regenerate and --register for shard registration.

## Evidence

- Change types: non-ui
- Proof of change: [unplaced compiler bytes](outer.bin) and [records](records.json) including hashes, FDEs, symbols, raw differences, relocation fields, switch destinations and controls.
- Runtime logs: [offline comparison](offline.log).
- Test results: Two clean probe compilations agree. Truncation, opcode damage and omission of any one field fail. Redirecting each reference by eight bytes separately passes masking and fails placement.

### Observations

Addresses are ELF VAs. The table at 0x6452f78 holds the destructor and
poll 0x2e3cb60 as RELATIVE addends with size 1368 and alignment 8.
The poll reads state +0x268 at 0x2e3cb7a. Its initial moves put 224
bytes at +0x130 and 48 at +0x210. The destructor reads the same state
at 0x2dfcbc8. States above 6 return. The LEA at 0x2dfcbdc references
seven signed displacements at 0x615d78. For entry i, the compiler's
PC32 addend minus 4*i gives the offset into the destructor. Each lands
at the observed destination below.

| State | Destination | Action before shared cleanup |
|---|---|---|
| 0 | 0x2dfcbec | Drop parts at +0, body at +0xe0, service at +0x110 |
| 1, 2 | 0x2dfcd92 | Return |
| 3 | 0x2dfcc56 | Drop dynamic future and clear +0x26c |
| 4 | 0x2dfcc05 | Drop dynamic future and clear +0x26b and +0x26c |
| 5 | 0x2dfccb7 | Drop dynamic future and enter header cleanup |
| 6 | 0x2dfcd01 | Drop the nested route at +0x270 and enter header cleanup |

State 6 calls 0x2df60f0 at 0x2dfcd08. States 3 through 5 read the
pointer and table at +0x270/+0x278 and check the table's destructor
and size before release. Header cleanup clears +0x26e, tests +0x26b
and calls 0x2df93d0 on +0x280 if live. Shared cleanup tests +0x269,
+0x26a and +0x26d for body, parts and service. The poll independently
sets +0x26c at 0x2e3cdb8 before storing the address-sized value at
+0x248, sets +0x26b at 0x2e3cf09, and clears +0x26a and +0x269 at
0x2e3cf6a and 0x2e3cf92.

The poll stores three distinct tables at +0x278. The checker ties
each RIP-relative LEA to the store, the following indirect poll slot
+24 and the immediate Pending state. It resolves both RELATIVE slots
and checks the size, alignment 8 and FDE starts for all six functions.

| State | LEA | Table | Size | Drop | Poll |
|---|---|---|---|---|---|
| 3 | 0x2e3cc52 | 0x64411d8 | 40 | 0x29e8cc0 | 0x29624c0 |
| 4 | 0x2e3ce28 | 0x644ae98 | 16 | 0x2aa96a0 | 0x2b77ef0 |
| 5 | 0x2e3d024 | 0x64534b0 | 304 | 0x2dee600 | 0x2e4dac0 |

The first pair is consistent with the [ConnectInfo destructor](../RE-002-node115-wave20-alloc-panic-link/).
The [corresponding poll candidate](../RE-002-i3929-harness-same-extent-wave2/)
is still unmatched. These are target-side table bindings only.

Rechecking that saved axum 0.6.20 candidate over the full 953 bytes
gives 843 raw and 841/873 outside its 20 original fields. Exactly four
movabs operands differ, at instructions 0x29625ec, 0x2962604, 0x2962662
and 0x29626bf. The first, third and fourth load 0x7a8e7472c26f427f,
the second 0x8fc9cf335bb7d1dc. The first word supplies the initial
bucket index at 0x296260e and its high seven bits agree with all 16
bytes of the control vector at 0x456470. Two XORs and an OR at
0x2962642..0x2962652 compare both words to a bucket key. This is
consistent with a type identifier lookup. The cause of the different
constants remains unknown. No extra mask or credit. Reproduce with
the script above and inspect the full poll using
`objdump -d -Mintel --start-address=0x29624c0 --stop-address=0x2962879 artifacts/node/115/hl-node`.

### Comparison and limits

Complete FDE and STT_FUNC 0x2dfcbc0..0x2dfcefe, exclusive end.
739/830 raw equal, 738/738 outside 23 four-byte RELA fields. Only
PC32, PLT32 and GOTPCREL with addend -4 are masked. Writing reference
minus four minus field VA yields 830/830. The switch table is checked
separately. The body is unique under this mask among 16 equal-length
FDEs. CFA, 14 LSDA sites and filters agree. Adding one word to the body
model preserves size and relocation positions but changes 37 unmasked
bytes. Removing the empty Peer destructor gives 809 bytes. The earlier
edition 2021 probe with a plain SocketAddr compiled to 664 bytes.

The inferred model uses three boxed extraction futures followed by the
route. An empty Drop implementation models a live flag without a runtime
destructor call. It does not identify the peer type. Extractor results,
errors, the extra body word and application semantics remain unknown.
This build's request Parts (356 versus 180 bytes at 0x2df6b30) and
Incoming-based body (528 versus 694 at 0x2df7370) differ from the target.
The existing [Parts](../RE-002-i3929-harness-same-extent-census/) and
[Hyper Body](../RE-002-node115-hashbrown-hyper-upgrades/) registrations
are separate candidates. The call references are placed, but this probe
does not close those implementations. HeaderMap and service cleanup
match outside relocations. The nested route, single and batch objects
reproduce all 1,371 saved bytes and their placements. All seven helpers
are excluded. Compiled extractor tables, allocator and unwind implementations,
the poll body and whole ELF remain open. Next test whether the original
axum crate identity can be recovered for the lookup at 0x29624c0.
