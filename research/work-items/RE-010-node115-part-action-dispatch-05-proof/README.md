# RE-010 #3924 · Nested display-name result forwarding

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component action-dispatch. Source tests recorded on ee38fbde8dec62a8a014d28f7267553dfddc16a7
plus this change. Boat advances main between calls. See tests.txt for source hashes,
compiler, checks before manifest creation and results. Independent MIT Rust.

## Observation

Starting from RE-010-display-name-path-115's table identification, the signed
entry at ELF VA 0x60a3ac selects 0x2bdc64d inside the dispatcher. The arm passes
input +8, a 16+4 byte key copy and output at rsp+0x70 to 0x2392200 at 0x2bdc670.
The wrapper branches unsigned below 101 on [rsi+16]. Otherwise it stores 0x158
at output +16 and rsi at +24, then joins the tag 15 store without a core call.
Zero skips allocation and copy but joins the call at 0x239228d. A returned
0x1a2 selects tag 14 and skips payload writes. On other words seven vector
copies move stack [32,144) to output [16,128), preserving the word.

After the arm jumps to 0x2bdc94e, the branch at 0x2bdc954 can skip two calls.
At their common continuation 0x2bdc996 eight vector copies forward stack
[112,240) to [rbx,rbx+128) before return. Thus the wrapper's original input
pointer at stack +136 lands at result +24 on the selected skip path.
The verifier pairs loads and stores by register, including the out-of-order
stores. It rejects a destination changed from +16 to +32 and a threshold
changed from 101 to 100 after digest verification. offline.txt records actual
FDEs from .eh_frame, raw bytes, selected xrefs, disassembly and comparisons.
No masks or compiler identity claim. FDEs describe unwind coverage.

## Reconstruction and limits

The no_std lib.rs core uses alloc String and BTreeMap with no Cargo dependencies.
contract.rs covers replacement and list sequences, adversarial_115.rs checks
ordering, byte limits and own duplicates. The separate decision crate takes
predicates. New nested.rs calls the real core on admitted inputs and models
the retained descriptor as borrowed text. tests/nested.rs compiles it directly,
checks unchanged maps, borrow identity, last-key-byte distinction and mutations.
Eleven Rust replies are compared with static ELF constants under supplied
fixture equalities. Core interpretation follows RE-010-node115-display-name-state.
No native execution, wire or authorization inference, allocator failure model,
opaque payload semantics, proof of initialized padding or timing helper effects.

An initial lib.rs edit failed make verify because the older state packet pins
that file. Restored it byte-for-byte and reran successfully. The module remains
test-linked only. Coordinator candidate for semantic integration is wrapper
[0x2392200,0x2392308) and the return copy, zero newly matched bytes.
action-dispatch/src/selection.rs arm 19 still calls accounts.rs set_name which
calls the core directly. Export and integration need separate ownership review.
No registry or gate changes.

## Replay from repository root

```sh
p=research/work-items/RE-010-node115-part-action-dispatch-05-proof
s=src/node115-display-name-state
make doctor && make verify
cargo +1.95.0 test -j2 --locked --offline --manifest-path $s/Cargo.toml
cargo +1.95.0 test -j2 --locked --offline --manifest-path $s/Cargo.toml --release
python3 $p/verify.py >work/out05 && cmp work/out05 $p/offline.txt
(cd $p && sha256sum -c MANIFEST.sha256)
```

Use the Python and Capstone versions in offline.txt for exact formatting.
