# RE-010 #3914 · NonceSet caller binding on node #115

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `b4817022ae0737c414368847ad8a44fc441a6828`. Component
`l1-shared`, worker nested-l1-shared-018. All addresses are linked ELF VAs.

## Question

What consumes the decoded ring outside the child? In
`src/l1-shared/identity/nonce_set_downstream/l1`, the serde-only
`l1sh_l1` defines NonceSetDe and checks strict order in From. The sibling
`user` crate's Holder and decode are a build probe. Neither its u64 map key
nor its list establishes the target container. The shared nonce implementation
is separate. The [prior match](../RE-010-node115-l1-shared-nonce-set-byte-matches/README.md)
identified the downstream decoders and the defining-crate cross-check.
This adds their outer caller paths.

## Observations

Direct E8 xrefs into those three decoders led to these caller candidates.
Each row has a distinct 3,355-byte caller FDE. The verifier uses the TSV
only to locate records, reads 12 actual .eh_frame FDEs and follows a
223-instruction path from each caller entry to ret. It resolves each decoder's
RIP-relative NonceSetDe name, length, provider call and result stores.

| Caller | First helper | Second call site | Nonce decoder |
|---|---|---|---|
| 0x1b27f60 | 0x1a03ff0 | 0x1b28465 | 0x2923c30 |
| 0x3369840 | 0x32e36c0 | 0x3369d45 | 0x4227d30 |
| 0x4bbfaa0 | 0x4981a70 | 0x4bbffa5 | 0x5b07c50 |

For fresh marker 0x92 with sufficient bytes and depth, the low nibble
enters EBP. The first call at caller+0x214 receives a descriptor
(0, rsp+0x130, 20) via RDX. On tag 9 the caller reads that buffer.
Count one branches away before the second call. At +0x505 the same
reader is in RSI and RDI points to rsp+0xa0. The zero tag edge at +0x53a
leads through a NEG overflow guard on the first payload word. Count two
at +0x8d9 selects the path staging a zero tag at rsp+0xf0 and the four
nonce words at rsp+0x110 through rsp+0x12f. After the depth check,
four vector stores return the 64-byte record via the original output pointer.

Static byte labels track the first buffer to output [8,28) and the complete
nonce payload to [32,64), preserving order across shifts, spills and reloads.
No meaning is assigned to [28,32). The [ordering evidence](../RE-001-node115-nonce-ordering/README.md)
supports interpreting the four words as capacity, pointer, head and length.

## Inferences and limits

This is consistent with a two-element MessagePack sequence containing a
20-byte value and a NonceSet. A user address is plausible. Its type, the
enclosing collection and any admission policy remain open. The next step
is to resolve the first helpers' accepted encodings and tag construction.
The static check selects branches under explicit assumptions, including
successful helper returns, ordinary capacity and available depth. It models
moves from the saved-output block onward with opaque helper outputs.
It does not evaluate the helper bodies, prove input reachability, cover
all paths or establish full function equivalence. No target execution,
normalization, Rust build, registration or progress change.

## Evidence

Change types: non-ui

Test results: From the repository root with the existing #115 FDE index,
run the commands below. The log header lists Python, Capstone (x86-64
Intel detail mode) and pyelftools versions in order.

```sh
make doctor
make verify
p=research/work-items/RE-010-node115-nested-l1-shared-018-proof
python3 "$p/verify.py" >work/replay018
cmp "$p/offline.log" work/replay018
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: Three caller bindings, including the middle cross-check.
After authentication each caller copy is separately corrupted in memory
at +0x506 (call displacement) and +0x94e (store destination changes from
rsp+0x118 to rsp+0x110). All six must fail at the corresponding structural
or byte-flow check. No shared source or registration changes.

Runtime logs: [offline.log](offline.log) records selected raw bytes,
decoded instructions and rejected mutations from the verifier above.
