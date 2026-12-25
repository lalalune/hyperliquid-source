# RE-004 #3908 · Genesis user text in two #115 MessagePack paths

Worker new23-assets-565, assets. Tested base
`7d2f6c337ac86e8b3f242831feb0dd7fcb25b2db`. Static Linux AMD64
`artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Change and scope

Under src/node115-assets-token-genesis-ser, l/src/wire.rs adds
`GenesisWire(&g)` and l/tests/genesis_wire.rs imports it directly. This
borrowing serializer uses the original L1Map iterator for ring and tree,
the existing token map serializer and the ordered blacklist. It preserves
the Wei and Token wrappers. The old H160 derive emits an array16 of
20 integers (dc 00 14). It produces the wrong user bytes even when the
parent compiler output matches. The opt-in view encodes both occurrences
as str8 of length 42 (d9 2a), including leading zeroes.

RE-004-i3908-assets-token-genesis-ser/MANIFEST.sha256 pins the library
root, model, manifests and lock. A trial using vendored impl-serde 0.4.0
directly in H160 changed those inputs and produced a 1204-byte owned set
collector versus 692 in this target. Reverted. No pinned source or
default behavior changed. Consumers still need to include the module
as in the test until the coordinator can update that packet. No other
workspace changes besides these two files and this evidence packet.

l/src/lib.rs exercises serde, rmp-serde and serde_json. Its generic
decode helper is unused here. l/src/tokgen.rs owns the types, iterator
and owned-buffer helper. b/src/main.rs is a jemalloc exercise harness
whose empty argument would index b[0] in exercise. It never populates
the blacklist. Tests construct values directly and check the fallible
rmp-serde result too. No new dependencies or captured execution.

## Observed

The seed catalogue has no address seeds. The assets row at 0x3bfdb40
and its separately built twin at 0x2759150 already have parent credit.
The former's actual post-ThinLTO ELF symbol has 11 RELA fields.
Only those 44 bytes are excluded from its structural comparison.
34 raw differences, none elsewhere. The log gives both compiler bodies
in hex, ELF relocations (numeric x86-64 types 2 PC32, 4 PLT32, 9 GOTPCREL)
and focused target instructions. Disambiguators are abbreviated.
Destinations are decoded observations, never used to fill object bytes.
The verifier reads the indexed PC-relative FDE records from the ELF,
checks complete linear decoding and local direct branch boundaries for
eight bodies. It does not interpret unwind programs or prove reachability
of every block.

* 0x3bfdca0 calls 0x4131db0. Both row sites call 0x41bdb00,
  which writes 92 on the normal pair path and calls 0x41ce910 before
  the value writer 0x41d06f0. The first element calls through GOT
  0x64e4d08 at 0x41cea08 then calls 0x41c6610.
* 0x3bfde37 calls 0x4152580. After the tree iterator at 0x37c5980
  the two writer branches use the same slot via rbx and the same
  string helper. All three sites set lengths 42 and 20 and clear r8d.
  The slot has R_X86_64_RELATIVE addend 0x2eabb50. That routine stores
  0x7830, tests the flag against the high-nibble zero condition and
  references 0123456789abcdef at 0x455d40. The string helper branches
  at 32 and 256 and stores d9 then the length byte for this range.
* Prior dex-registry-sub-deployers-115 identifies the set and hex
  helpers. RE-002-node115-deps-wave-serde covers the rows collector,
  RE-002-node115-deps-wave-copies the element template and
  RE-002-node115-rmp-encode-link the string helper. This connects them
  to both genesis user fields and challenges the old derive.
  RE-001-i3925-vaults-btreeset-collect-seq covers a different 701-byte family.

## Inference and limits

The three sites imply fixed-width lowercase prefixed strings. Tests
compare complete compact records with expected bytes assembled using
the target alphabet, observed headers and standard MessagePack unsigned
integer encodings. The comparison includes zero, mixed and ff users,
127/128/max Wei, reverse ring versus sorted tree, token row, duplicate
set insertion and empty/15/16 set sizes. A changed final ELF digit in
memory and a truncated Rust record each fail comparison. The original
array prefix is a separate negative control. No dynamic target oracle.
No proof of JSON, named mode, allocation errors, integer helper identity
or binary equivalence of the new formatter. Its own ELF has a matching
digit table and rmp write_str relocation. No new byte registration.
Coordinator lead 0x4152580..0x4152834 lacks a standalone PROGRESS row
at this base. Its 692 bytes still require a matching dependency build.

## Offline replay from repository root

```sh
p=research/work-items/RE-004-node115-new23-assets-565-proof
python3 "$p/verify.py" >work/new565-replay.log
cmp "$p/offline.log" work/new565-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier sets RUSTFLAGS to `-C save-temps -C symbol-mangling-version=v0 -A warnings`
and runs these commands with the existing locked workspace.

```sh
cargo +1.95.0 build --bin recon -j2 -q --release --locked --offline --manifest-path src/node115-assets-token-genesis-ser/Cargo.toml --target-dir work/new565/final
cargo +1.95.0 test -p token_genesis_ser --test genesis_wire -j2 -q --release --locked --offline --manifest-path src/node115-assets-token-genesis-ser/Cargo.toml --target-dir work/new565/final -- --nocapture --test-threads=1
```

Two Rust tests passed. `python3 -m unittest tests.test_assets_token_genesis_ser_115`
passed five tests. `make doctor` exited 0. `make verify` exited 2 at
verify_packets with an unrelated digest mismatch for
`../../../src/exchange/src/perp_trade_limits.rs`. Earlier synced bases
989d665b6b and ad6844e07f stopped on frame-stream/src/lib.rs and
evm-rpc/src/handlers.rs respectively. Full suite and PR count remain
with integration. No gate or registry change.
