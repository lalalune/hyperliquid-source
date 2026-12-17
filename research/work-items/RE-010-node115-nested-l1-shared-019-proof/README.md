# RE-010 #3914 · Downstream NonceSet pair callers in l1-shared

Linux AMD64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Linked ELF VAs. Static observation and conditional data flow. Packet-only scope.

## Question and provenance

Which record supplies the two downstream nonce decoder calls?
`src/l1-shared/identity/nonce_set_downstream/user/Cargo.toml` builds
`l1sh_user` against l1sh_l1, serde and rmp-serde. Its sibling app black-boxes
decode on a synthetic input. Holder's u64 map and list force generic instantiation.
That build probe gives no production schema. The sibling l1 crate reconstructs
the sorted deque conversion. The [prior comparison](../RE-010-node115-l1-shared-nonce-set-byte-matches/README.md)
identifies both 353-byte decoders and providers. This packet follows their
incoming edges and outgoing results. The catalogue seed list is empty.
All 16 supplied FDE leads exist in the index. The two child-specific decoder
addresses instead come from user/src/lib.rs, independently anchored here by
the NonceSetDe literal and direct provider calls.

## Observations

A focused .text E8/E9 rel32 search for each decoder and then its caller gave
these direct call sites. The verifier rechecks the selected edges at decoded
instruction boundaries and checks the index against actual .eh_frame records.
See [raw instructions and bounds](offline.log).

| Loop site → pair | First reader | Pair site → decoder | Loop handoff → sink |
|---|---|---|---|
| 0x2b5e8a6 → 0x1b27f60 | 0x1a03ff0 | 0x1b28465 → 0x2923c30 | 0x2b5e94c → 0x2b6c660 |
| 0x4ed7655 → 0x4bbfaa0 | 0x4981a70 | 0x4bbffa5 → 0x5b07c50 | 0x4ed76fa → 0x4ef04f0 |

Relative to either pair entry, the fresh MessagePack fixarray path masks
the count with 15 and places it in ebp. Zero branches away at +0x1b3.
The first call at +0x214 sees a descriptor in rdx pointing at rsp+0x130
with length 20. On tag 9, count one exits at +0x4e2 before the second call.
At +0x505 the saved reader returns in rsi and rdi points to rsp+0xa0.
Tag zero takes +0x53a to +0x788. NEG overflow on the first payload word
branches to the same destination as count one. The count comparison at
+0x8d9 routes counts other than two away from the success stores.

The 64-byte success return has a zero first word, first field at [8,28)
and the four nonce words at [32,64). Bytes [28,32) remain unclassified.
The loops pass pointers to separate copies in rdx and rcx respectively.
The first field moves to rsp+0xb0 or rsp+0x70, the nonce to rsp+0x100
in both. Thus the downstream instances participate in decoding pairs with
a 20-byte first field. A user address and map insertion are plausible
interpretations. The actual key type, sink behavior and enclosing state
field still need independent confirmation.

## Evidence

- Change types: non-ui
- Test results: Linux x86-64, base b4817022ae0737c414368847ad8a44fc441a6828. Python, Capstone and pyelftools versions appear in the log in that order. From the repository root run the commands below.
- Proof of change: two distinct pair callers and two loop consumers. verify.py checks a selected CFG path and propagates distinct byte labels through the actual register, shift and memory transfers, clearing volatile registers across calls. The labels represent successful reader outputs. Conditional edge choices assume available input, marker 0x92, sufficient depth, successful fields and non-sentinel data. This is static slicing with call summaries. No captured code ran.
- Runtime logs: offline.log includes six negative results. After authenticating the ELF, the verifier separately perturbs each pair's call displacement, JE condition and first nonce store displacement in memory. Each must fail its own check.
- Limits: no indirect caller census, full CFG, alternate encoding or reader internals proved. No Rust identity comparison, masks, new registered membership or gate changes. Candidate caller FDEs for coordinator review are the two pairs and their loops. Next trace the sink key comparisons and enclosing field selection.

```sh
make doctor
make verify
p=research/work-items/RE-010-node115-nested-l1-shared-019-proof
python3 "$p/verify.py" >work/019-replay.log
cmp "$p/offline.log" work/019-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
