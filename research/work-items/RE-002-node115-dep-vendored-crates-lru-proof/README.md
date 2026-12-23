# RE-002 #3929 · Distinguishing two LRU value layouts at a #115 caller

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision `ada01a7998f7d37a75afc1b06bcb7a4d156f4fbf`.
All changes are confined to this packet.

## Observations

The vendor inventory and build provenance agree with the single
`z_vendor/lru/src/lib.rs` at file offset 0x446eb5. Neither pins a version.
The Wave 21 hb16 lock selects MIT lru 0.16.3 (crate SHA-256
`a1dc47f592c06f33f8e3aea9591776ec7c9f9e4124778ff8a3c3b87159f7e593`)
and hashbrown 0.16.1. Its Key20 writes 20 bytes directly to the hasher.
The release profile uses opt-level 3, overflow checks and ThinLTO. The
additional layout probe emits a relocatable object with rustc directly,
without a final LTO link. The two borrow functions keep peek available
separately in this build. With only the copy probes rustc inlined lookup
into two 342-byte bodies, unsuitable for standalone comparison.

Both copy probes call the **same** peek section via PLT32 at +11.
Its bytes match all 302 archived bytes of Wave 21 record 33. Against the
ELF, 270 bytes agree raw and the differences exactly occupy eight four-byte
fields. The log lists offset, relocation type and addend. No masks or
patches were applied. The previous hashbrown-lru-link packet resolves
seed, hash helper, panic calls and location references. This replay leaves
those destinations unresolved and checks field positions and kinds.
It does not repeat that link or claim the destructor.

The .eh_frame records bound peek at 0x24a61a0 and its caller at
[0x2a436e0, 0x2a43d66). The verifier decodes both recorded PC-relative
extents and walks ordinary branches from caller entry, treating calls as
fallthrough and excluding exceptional edges. At 0x2a437fb and 0x2a4390c
RDI receives R14+0x6b0 and RSI receives [RSP+8]. Both test RAX for null.
On hits they read 20 prefix bytes, one byte at +20 and two overlapping
16-byte ranges at +21 and +32. The first path carries byte 20 in BPL,
the second through [RSP+8] into EBP at 0x2a43a6a. Miss blocks supply 5
in the corresponding locations. RBX holds the incoming RDI output pointer.
The return block stores BPL at +20 alongside the other 47 bytes.
Miss payload bytes have no inferred meaning. Checks cover these instructions
and reachability of both calls, without exhaustive path or alias analysis.

## Interpretation and limits

A copied optional 48-byte value with a niche at +20 explains the boundary.
The Wave 21 Val48 model instead writes 5 at +44 for None. Its 56-byte
wrapper differs from the candidate only at displacement byte 49 (2c vs 14).
Thus the earlier peek match survives a layout change that matters to the
caller. The new model fits the observed marker under a direct copy
interpretation. A private conversion could also explain the stores.
Field types, alignment, enum meaning, cache ownership, local patches,
exact upstream release and original build flags remain open. Neither
wrapper is a native window candidate. No additional bytes or gates claimed.

## Evidence

Change types: non-ui

Test results: Linux AMD64, make doctor and make verify passed before adding
the packet. The first offline build lacked lru. Populate the pinned Cargo
cache once if necessary, then run the offline replay from repository root.

```sh
w=research/work-items/RE-002-node115-indexmap-hashbrown-wave21-census
cargo +1.95.0 fetch --manifest-path "$w/harness/hb16/Cargo.toml" --locked
```

```sh
set -e
p=research/work-items/RE-002-node115-dep-vendored-crates-lru-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/replay.sh" >work/lru-replay.log
diff -u "$p/offline.log" work/lru-replay.log
```

Proof of change: offline.log retains both wrapper bodies, the raw comparison,
FDE hashes and five rejected one-bit mutations in caller bytes after digest
validation. No captured executable runs. Integration suite deferred to reviewer.
