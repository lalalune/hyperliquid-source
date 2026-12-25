# RE-007 #3916 · RawMarginTier MessagePack writer placement

Worker new23-risk-520, risk. Tested base 989d665b6bf56d0d1cff0bdaa12b744fb720b766.
Linux x86-64 artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Coordinator candidate for existing node115-risk-codecs-469c500 in
research/byte-windows/risk-state-codecs.json. The prior RE-007-node115-risk-state-codecs
comparison left all seven call fields unresolved. The full interval
[0x469c500,0x469c6f6) now compares 502/502 after linking, up from 474/502.
No new extent, registry edit or milestone credit.

## Reproduce from root

    p=research/work-items/RE-007-node115-new23-risk-520-proof
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    python3 "$p/verify.py" >work/520repeat && cmp "$p/offline.log" work/520repeat

Needs the existing work/index/node-115-fde.tsv, Python with Capstone 5.0.7 and
pyelftools 0.32, GNU objcopy 2.42 and Linux x86_64 Rust 1.95.0 including rust-lld.
The verifier runs these builds with the crate manifest and work/520build target directory.

    cargo +1.95.0 test -q -j2 --locked --offline --manifest-path src/node115-risk-state-codecs/Cargo.toml --target-dir work/520build -p risk_state_codecs --test margin_tier
    RUSTFLAGS='-C save-temps -C symbol-mangling-version=v0 -A warnings' cargo +1.95.0 build -q -j2 --locked --offline --manifest-path src/node115-risk-state-codecs/Cargo.toml --target-dir work/520build --release --bin recon

The new l/tests/margin_tier.rs checks six values in both encodings through
serde 1.0.229, rmp-serde 1.3.0 and rmp 0.8.14. It rejects the malformed
compact tier 92 00 00 through the Rust NonZeroU8 reader. This last control
makes no claim about the target reader. No captured code executes.
The existing binary retains jemalloc and exercises JSON as well. Its synthetic
tagged deployment and indexing of tier zero establish no production caller.

## Observations and inference

verify.py checks the actual PC-relative FDE starts and lengths, complete
instruction decoding and local direct jump boundaries. The two registered
rmp-serde callers at 0x41a29b0 and 0x41a73a0 have four and one calls respectively
to this writer. offline.log records their sites, both source object sections
in hex with ELF relocation types, addends and symbols, the linked writer and
selected native instructions. Type 4 is PLT32, 2 is PC32 and 9 is GOTPCREL.

At 0x469c515 the flag at serializer +27 feeds XOR 1, shift 4 and OR 0x82.
The two conditional skips bypass the lowerBound and maxLeverage key stores.
The first argument load at 0x469c593 reads eight bytes from offset zero.
The second at 0x469c5fc zero-extends one byte at offset eight. Both call
write_uint. These observations and the derived Rust serializer support
compact array 0x92 versus named map 0x82 with that field order.

Two independent RE-002 linked-code archives supply the placements. The verifier
matches each symbol record, hash and entire helper FDE to #115. The disjoint
oracle pair iterator at 0x41c7cc0 independently checks the exact two shared
v0 symbols against three call edges. Its FallibleWriter overload is distinct.
It has 39 differing bytes within 44 relocation bytes and receives no credit.
The writer link uses only the helper symbol definitions and registered start.
LLD resolves seven real PLT32 fields with addend -4. No writer operands are
inputs to that resolution. Swapping helper definitions changes 21 bytes
across all seven fields. No masking or instruction edits.

The local write_uint has 926 bytes versus 901 in the separate matched rmp build.
Local reserve has the same 142-byte extent, which alone gives no identity.
The result relies on the independent helper builds, without claiming one
integrated build. GNU ld encountered unrelated hidden symbols and direct
section extraction lost undefined references. LLD initially required the
unwind personality. The replay omits exception sections with objcopy,
checks unchanged writer input and garbage collects unrelated sections.
Unwind equivalence, the two outer caller bodies, higher-level margin rules,
decoder parity and whole-node equivalence remain open here.
