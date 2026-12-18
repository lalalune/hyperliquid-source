# RE-011 #3918 | Signed and unsigned transactions to wire at 0x176a1f0 and 0x176b400

Component evm. Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base b659f4b9ef plus the lane's RE-011-evm-tx-collect-1768fe0.
Static question from RE-011-node115-evm-function-ownership — do both
callers of 0x1769260 convert all five transaction variants?

## Evidence

All ranges are ELF VAs, exclusive ends from actual .eh_frame FDEs.
The indirect call at 0x434c167 inside the 0x434bda0 FDE passes output
at rsp+0x390 and input in rsi. Its slot 0x64e22c8 is RELATIVE to
0x176b400. A load from input+0 indexes five signed displacements from
0x4813c0. The jump at 0x176b426 is unchecked. In the rebuilt model
the input must already contain a valid enum. No claim about invalid tags.

| Index | Jump VA | Inferred arm |
| ---: | --- | --- |
| 0 | 0x176b428 | Legacy |
| 1 | 0x176b7b3 | EIP-2930 |
| 2 | 0x176b62d | EIP-1559 |
| 3 | 0x176b6dc | EIP-4844 |
| 4 | 0x176b487 | EIP-7702 |

The first four unsigned paths transfer payload fields and set the destination tag.
Only arm 4 constructs an iterator from input+0xa0, +0xa8 and +0xb0,
computing its end with a stride of 136. Call 0x176b52b reaches the
128-byte-row authorization collector at 0x1769260. The returned vector
goes to output+0xa0. The landing pad at 0x176b85e drops the access list
at input+0x88 via 0x176c000 and calls a Bytes destructor through slot
+0x20 at 0x176b87d. That helper walks 48-byte rows with 32-byte storage
keys. Its two allocator references resolve to slot 0x64df4a0.
The unwind path uses PLT 0x63f0a50 (JUMP_SLOT 0x64ee178 for
_Unwind_Resume) and panic slot 0x64df4c0 (RELATIVE to 0x1680cab).

### Signed path

At 0x1769086 the in-place collector calls through RELATIVE slot 0x64e22c0
to 0x176a1f0. Its table at 0x4813ac similarly selects five arms. In the
same order as above the labels are 0x176a21b, 0x176ab84, 0x176a6ff,
0x176a915 and 0x176a38f. Each copies the selected envelope via memcpy
and tests the cached hash state. For example the Legacy path copies
256 bytes to rsp+0x5f0, tests the word at rsp+0x6e8 and branches on
nonzero to 0x176b12e where it calls 0x176d128. It writes the signature
starting at output+0xe0. The EIP-7702 arm calls 0x1769260 at 0x176a5b7.

This fits consuming a signed envelope via into_parts, initializing its
OnceLock on demand even though the wire result discards the hash.
signed.rs declares five external Rust hash operations. Only their call
boundaries in the model are assumed. The unlinked conversion object is
retained via no_mangle, and the final harness executable has no use for
this path. No hashing or signing implementation is claimed.

## Implementation and comparison

Independent Rust in unsigned.rs and signed.rs reuses MIT layout work from the transaction
packet and the locked RE-011-node115-evm-auth-list-wire-1769260 harness.
The first two rows reproduce existing windows (5775 bytes, 5667 raw equal).
Their object text hashes match RE-011-node115-evm-tx-wire-176b400 and
RE-011-node115-evm-signed-wire-176a1f0 from e0453c92b9. The additional
checks here connect the incoming edges to the tables, exception handlers,
helper graph and callback vtables. No new registry credit.
The other two are independent checks of
existing windows using the exact symbols referenced by this rebuild.

| Full FDE | Raw equal | Object relocations | Unequal outside fields | LSDA bytes equal |
| --- | ---: | ---: | ---: | ---: |
| 0x176b400..0x176b88e | 1148/1166 | 5 | 0 | 28 |
| 0x176a1f0..0x176b3f1 | 4519/4609 | 28 | 0 | 108 |
| 0x1769260..0x1769424 | 417/452 | 9 | 0 | 24 |
| 0x176c000..0x176c080 | 120/128 | 2 | 0 | absent |

bodies.bin contains only compiler-produced object text. census.json has
raw hashes, offsets, symbol bindings, FDE bytes and LSDA. The only masks
are four-byte PC32, PLT32 and GOTPCREL fields with addend -4. Both tables
remain unequal as raw data (20 zero bytes each in the object). Each table
PC32 relocation targets the rebuilt text section and the label computed
from its addend agrees with the corresponding target jump. All three
authorization literals compare equal before any dynamic pointer placement.
The frame programs match excluding CIE references, start PCs and LSDA
pointers. The collector object also has four extra terminal DW_CFA_nop
bytes and a correspondingly larger length. Its LSDA still matches.

The signed panic Location at 0x6410688 points via RELATIVE to 0x442e47.
Its 86-byte futex.rs filename also matches the referenced object section.
The twelve additional comparisons in census.json follow symbol references
from the signed caller to five OnceLock initializers, five envelope drops,
and the two further drops they call. All match outside their own relocation
fields. offline.log gives full FDE sizes and raw counts. The initializers
have identical unplaced code. Each distinct symbol is tied to its own
caller field and target, without additional registry credit. Only text
and operand bindings are checked for these twelve. Their exception tables,
nested literal pointers and transitive implementations remain open.

### Hash callback edges

callbacks in census.json records a separate target-only check. Each
initializer passes a distinct vtable, a common Location at 0x64106e0
and the same Once call slot 0x64df9f0. Each table starts with 0, 8, 8
and two RELATIVE pointers at +24 and +32. Both methods in each pair
compute the same signature address in rdx and reach the same target.

| Arm | Initializer | Vtable | Signature offset | Target |
| --- | --- | --- | --- | --- |
| Legacy | 0x176d128 | 0x6410810 | 0x90 | 0x14326a0 via 0x64df970, ecx zero |
| EIP-2930 | 0x176d203 | 0x6410770 | 0xa0 | 0x176f5a0 |
| EIP-1559 | 0x176d171 | 0x64106f8 | 0xb0 | 0x1769d00 |
| EIP-4844 | 0x176d1ba | 0x6410798 | 0xd0 | 0x176f0b0 |
| EIP-7702 | 0x176d0df | 0x6410838 | 0xc0 | 0x1768190 |

The 48-byte prefixes here locate calls only. They are excluded from
body counts. The callback ABI and hash semantics beyond the observed
edges remain inferred. No source vtable identity claim.

The two large payload destructors are retained by address. Without this
second use, the signed EIP-4844 and EIP-7702 drops in a trial compiled to
275 and 279 bytes instead of the observed 113 each. Retention yields
calls to 0x176c1a0 and 0x176c260 respectively. Original retention reasons
are unknown.

## Reproduce

Linux x86-64, Python 3.12, pyelftools 0.33, Capstone 5.0.7. From the root:

```sh
D=research/work-items/RE-011-evm-tx-wire-176a1f0
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-011-node115-evm-auth-list-wire-1769260/harness/Cargo.toml
objdump -d -Mintel --start-address=0x176a1f0 --stop-address=0x176b88e artifacts/node/115/hl-node
python3 -B "$D/census.py"
(cd "$D" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

The fetch is only needed for a cold cache. The script copies the harness
under work/, retains its lock and exposes the unsigned conversion to black_box.
Two target directories build with cargo +1.95.0 rustc --release --offline
--locked -j5 -- -Csave-temps, ThinLTO, 16 CGUs, opt-level 3, overflow
checks and the prior alloy-eip7702 0.6.3 vendor-path remap. No binary is
run. Use --write to regenerate the evidence.
offline.log records short and long body, opcode, missing relocation,
swapped table and recompiled wrong-field controls. Substituting nonce
for Legacy gas limit yields 1170 unsigned and 4614 signed bytes. An earlier field-by-field model
without destructuring EIP-7702 retained a 192-byte memcpy.

## Limits

The transaction names, Bytes representation and field semantics are
inferences. Equally placed fields do not uniquely identify source types.
No equivalence claim for the caller, destructor vtable, allocator,
panic internals, dynamic literal pointees, CIE/personality or whole ELF.
No gate change. See RE-011-evm-signed-once-176d330 for the callback comparisons.
Next isolate the four typed hash body mismatches.
