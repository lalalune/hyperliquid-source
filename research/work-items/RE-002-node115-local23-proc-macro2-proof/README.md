# RE-002 #3929 / proc-macro2 and the gossip MessagePack field visitor

Linux x86-64 node #115, ELF virtual addresses in artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and evidence baseline `3ec973d625a1aced38545d4d46000651ed099323`.
Worker local23-proc-macro2. Scope is foundation / vendored-crates and its
node-runtime caller. Can the real derive build account for the three disputed
and one unsettled constant references in the registered reader at 0x48d0280?

## Source and feature binding

The local Cargo patch selects src/node-runtime/vendor/proc-macro2-1.0.107
(MIT OR Apache-2.0, recorded VCS ed8a5497669cd63db33bf24646f261b012bbbc4a).
The verifier pins the vendor checksum manifest and verifies all 32 listed files.
The package checksum in offline.log agrees with RE-012-node115-gossip-config-decoder/packages.tsv.
No local changes to those payloads were detected. Archive provenance relies
on the prior comparison, with no new download.

The actual path graph enables serde derive. serde_derive 1.0.229 requests
proc-macro2 ^1.0.74 with defaults off and proc-macro on. The resolved feature
set is just proc-macro, also used via quote 1.0.47 and syn 3.0.10.
serde_derive/src/de/identifier.rs uses proc_macro2 TokenStream and Literal,
generating alias matches for strings and Literal::byte_string for byte keys.
src/node-runtime/src/gossip_config/file.rs derives Deserialize on
GossipConfigFile renamed GossipConfigInner. Its from_msgpack calls the generated
deserialize with rmp-serde 1.3.0 and depth 32.

This establishes a host build input. Neither RE-002-node115-vendor-inventory
nor RE-002-build-provenance/provenance-115.json identifies a proc-macro2
version. The ELF search for proc-macro2 and proc_macro2 returned no literal.
The target has rmp-serde path evidence. The generated comparisons cannot
distinguish the target macro implementation, version, feature union, local
forks or private build flags. No native proc-macro2 ownership is inferred.

## Observations

RE-012-node115-gossip-config-decoder already connects the file reader to
0x48d0280. RE-002-node115-harness-rematch-06 names GossipConfigInner in
node_types despite the generic catalogue label. The seed search added no
independent attribution. The new result resolves four data uses in that row.

* The call at 0x50dbf7b reaches the 8,702-byte FDE [0x48d0280,0x48d247e).
  The verifier decodes the PC-relative start and range from .eh_frame
  0x12d9d68 with CIE 0x103d604, checking the index extent. It hashes the
  prior independent state harness body and target separately. All 515 raw
  differences are within the 548 recorded relocation bytes. The log hashes
  their ordered offsets. The prior comparison remains intact.
* The key length minus five indexes 0x811060 after an unsigned bound of 14.
  Lengths 17 and 19 enter 0x48d0df6 and 0x48d0e25. Each arm combines two
  pcmpeqb results with pand and tests a pmovmskb result against 0xffff.
  The 17-byte case zero-extends byte 16 and movd clears the upper lanes.
  The 19-byte case reads at offsets 0 and 3, overlapping 13 bytes.
* Success selects tag 3 or 5 (the latter via 0x48d0f67). Mismatch selects
  6. The join at 0x48d0e53 stores the tag and success discriminator 9,
  then jumps to 0x48d05b0. Table 0x81109c dispatches these tags to
  0x48d06c3, 0x48d077f and 0x48d07dd. The first two have duplicate-field
  branches to 0x48d206b and 0x48d2017.

| Prior FDE offset | Prior verdict | Fresh object PC32 offset | Target VA | 16 bytes consumed |
|---|---|---|---|---|
| 0xb7e | ! | 0x7d6 | 0x453da0 | reserved_peer_ip |
| 0xb8e | ? | 0x7e6 | 0x456690 | s and 15 zero bytes |
| 0xbad | ! | 0x805 | 0x4561d0 | split_client_blo |
| 0xbba | ! | 0x812 | 0x451710 | it_client_blocks |

The earlier mismatch previews extend past the SIMD loads. The earlier
unpadded verdict also disagrees with the 16 bytes actually read. The fresh
object resolves all four R_X86_64_PC32 operands via their section symbols,
symbol values and addends (-4 plus the four-byte distance to next IP).
All 64 bytes agree. The independent 93-byte excerpt at from_msgpack+0x7ce
has 76 raw equal bytes against [0x48d0df6,0x48d0e53). The other 17 are
16 displacement bytes and one byte of the local je displacement (0x120
versus 0x110). No normalization or patching. The log contains source hex,
raw difference offsets, resolved loads and two single-bit corruption controls.

**Coordinator candidates** are the three 16-byte data ranges starting at
0x453da0, 0x4561d0 and 0x451710. The fourth is shared with
node115-i11363-dobj-w1-456690. No additional code coverage is claimed.
Caller integration supports reserved_peer_ips and split_client_blocks
recognition. The scope excludes complete fresh caller identity, the remaining
drop/helper, location and unwind references, and whole-node equivalence.
A next comparison could check the five disputed drop calls to 0x5249e80.

## Evidence

Only this packet changes. verify.py performs the static and source checks,
offline.log captures stdout and MANIFEST.sha256 covers those files and this
report. Run from repository root on Linux AMD64 with the versions in the log.

```sh
P=research/work-items/RE-002-node115-local23-proc-macro2-proof
python3 "$P/verify.py" > work/local23-proc-macro2.log
cmp "$P/offline.log" work/local23-proc-macro2.log
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

The original cargo +1.95.0 tree --manifest-path src/node-runtime/Cargo.toml
--locked --offline -i proc-macro2 -e features refused the stale lock.
A scratch copy of the actual manifest and lock links to the real source and
path dependencies. cargo +1.95.0 metadata --offline --format-version 1
adds only the node115-db edge and local shlex 1.3.0 package. Both lock
digests are pinned. The build uses cargo +1.95.0 rustc -j2 --offline --locked
--release --lib --target-dir target -- --emit=obj with the original release
profile (opt-level 3, panic abort, one codegen unit). No target execution.

make doctor passed. make verify passed artifact and import verification,
then timed out during tools/verify_packets.py at both 60 and 300 seconds.
No repository-wide pass or baseline test failure is inferred. No inventory,
catalogue, source, progress gate or infrastructure edits.
