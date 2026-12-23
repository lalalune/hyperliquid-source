# RE-010 #3914 · First two token names entering the #115 scan

Worker nested-l1-shared-022, component l1-shared. Linux x86-64 node #115
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `d3234f7d7819d7d40036faeca0779479bb05edbd`. Independent Rust, no reference source.

[Prior scan proof](../RE-010-node115-part-l1-shared-05-proof/README.md)
starts at 0x3c48ec1. [Spot charge](../exchange-spot-deploy-charge-115/README.md)
identified the USDC builder in another context. This packet binds it to
the registration input and reconstructs its entire 66-byte FDE.
No overlapping catalogue window on this base. Seed list empty.

## Observations

In FDE 0x3c48b40 the request's first 32 bytes land at stack +0x10.
After earlier checks, 0x3c48c4c reads [state+0x28]. Zero skips the
unsigned size <= 5 and wei >= size + 5 checks. Both paths pass a
four-byte HYPE/deployer test before the count split at 0x3c48ce1.

* Zero calls through 0x64e9668 at 0x3c48d27. Its RELATIVE addend
  0x421b150 writes 4, pointer to USDC, 4 into stack +0xa0 onward.
  Bytes at stack +0x28/+0x29 must both equal 8. Length at +0x20 must
  equal the returned length. bcmp compares the pointed bytes using
  that length. Equality takes 0x3c48eb1 through cleanup to 0x3c48ec1.
  Mismatch takes 0x3c48d84 through cleanup to tag 0xee, 22 bytes
  at 0x7bc0d9 ("unexpected first token").
* One requires length 4 and little-endian 0x52525550 (PURR).
  Equality jumps directly to 0x3c48ec1. Failure selects tag 0xee,
  23 bytes at 0x7bc0ef ("unexpected second token").
* The join reloads count and only then checks [state+0x358].
  Zero builds the 344-byte-stride range and supplies the same name
  pointer/length to 0x3d2a6b0 at 0x3c48f04. Nonzero skips that call.

## Interpretation and limits

Using the [parent spec mapping](../RE-005-node115-token-id-derivation/README.md),
the empty registry requires USDC with (szDecimals, weiDecimals) = (8, 8).
Setting the duplicate bypass cannot bypass these initial restrictions.
The child `src/node115-token-id/name-gate` implements the scan and a
register_with_names adapter to parent TokenIds. Its standalone synthetic
tests can supply inputs excluded by these caller checks. No production
linkage of that adapter or this packet is claimed.

Coordinator candidate only, first.rs first_token_name [0x421b150,0x421b192),
FDE 0xe8af7c. The ordinary String probe gives 77 bytes. The comparison
version uses inferred external allocation and failure interfaces. Raw
58/66 equal, placed 66/66 with no masks. Two R_X86_64_GOTPCREL fields
at +11 and +62 use slot + addend (-4) minus field VA. Slot targets are
checked independently in .rela.dyn. Allocator semantics, unwind and
native ownership remain open. Neither Rust probe is linked or run.
No new scan membership. Caller checks cover selected instructions and
direct branch boundaries within its FDE, excluding earlier validation,
counts above one beyond the split, complete caller identity and runtime
behavior. No gate changes.

## Evidence

Change types: non-ui

Test results: Base above plus this packet. From repository root on Boat,
run the following. Four child tests passed. Tool versions in offline.txt.

```sh
p=research/work-items/RE-010-node115-nested-l1-shared-022-proof
make doctor
make verify
cargo +1.95.0 test --offline --locked -j2 --manifest-path src/node115-token-id/name-gate/Cargo.toml --target-dir work/022target
python3 "$p/verify.py" >work/022-replay.txt
cmp "$p/offline.txt" work/022-replay.txt
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: verify.py parses three real .eh_frame entries, checks
the caller route, builds first.rs with rustc +1.95.0 --crate-type lib -O
--emit=obj and compares the complete constructor. In-memory corruptions
change USDC and redirect equality to the valid failure block.

Runtime logs: [Raw offline comparison](offline.txt) includes both rejections,
target, raw and placed bytes and decoded caller excerpts. RIP-relative
operands are displayed as resolved addresses. Static only.
