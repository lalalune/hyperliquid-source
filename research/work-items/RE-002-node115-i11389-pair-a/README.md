# RE-002 #11389 · Hyper server cleanup on the h2 path

Foundation / vendored-crates. Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Started at `b3bf5274e4bec670e6f22d8c41234b90500762dc`. Shared main advanced
to `c46f43fc0e5afb0a7209083e0039c82aabd73194` for final registry replay.
The starting catalogue had 60,692 of 60,772 vendored windows qualified.
The seed list was empty. No online PR lookup or submission.

**Question.** Does peer address information explain the partial
`node115-i3929-hse-2aadfc0` called by the large server poll at `0x2a66330`?

## Evidence

**One complete 489-byte replacement candidate.** Original ELF VA
`[0x2aadfc0,0x2aae1a9)`, file offset `0x2aacfc0`, decoded FDE `0x1175e20`.
The Rust object function and its entire executable section have that extent.

| Build | Raw equal | Equal outside 24 fields | Unexplained |
| --- | ---: | ---: | ---: |
| [Existing plain Router, record 1164](../RE-002-i3929-harness-same-extent-census/census.json) | 394/489 | 382/393 | 11 |
| Peer service, post-import thresholds 60 and 100 | 405/489 | 393/393 | 0 |

One relocation-qualified window, zero raw-equal windows, zero unmatched
windows for the selected replacement. Every changed fixed byte was 32
higher in the node. The new object supplies all eleven. Only the four
bytes of each ELF RELA operand are excluded, 14 PLT32 and 10 GOTPCREL,
all addends −4. Their offsets and kinds also agree with the prior build.
The 85-byte LSDA, type list, personality, CIE and call frame program
match using [the repository parser](../../../tools/unwind_compare_115.py).
It compares resolved personality and LSDA separately from their pointer
fields. No additional padding removal or instruction transformations.

The registered NewSvcTask poll at `0x2a64be0` calls `0x2a66330` at
`0x2a64c66`. The latter calls this cleanup at `0x2a690a1`, `0x2a69a84`,
`0x2a6a2cc` and `0x2a6a48d`. At `0x2aae0b6` and `0x2aae154`, the
cleanup adds `0xc0` to RBX, where the plain service adds `0xa0`.
The normal jump at `0x2aae0cb` and unwind call at `0x2aae15e` both
reach `0x2aab980`. The rebuilt relocations name the drop of Hyper's
HTTP/2 server State over Rewind<AddrStream> and the Axum boxed body.
The [registered helper](../RE-002-node115-hyper-client-objects/census.json)
agrees in full type spelling before the Rust symbol hash and on 461 fixed
bytes of its 561-byte FDE. Its two reported callee differences remain open.
The poll also calls that helper directly at `0x2a67a0a`.

[records.json](records.json) stores complete body hex, unwind data, hashes,
prior differences as offset/old/target, and scoped direct xrefs. Each field
is offset/kind/addend/symbol. References give offset, decoded destination
or GOT slot, and slot resolution where applicable. Four AddExtension drops
resolve to `0x2ab04c0`, six sdallocx references through `0x64df4a0`.
Destinations alone do not prove all helper bodies or dynamic dispatch.

## Implementation and comparison

[probe.rs](probe.rs) instantiates Hyper 0.14.29 with AddrStream and
Axum 0.6.20 AddExtension<Router, ConnectInfo<SocketAddr>>, the service
returned by Axum's connect-info constructor. See Hyper `src/server/conn.rs`
lines 166–189 and Axum `src/extract/connect_info.rs` lines 92–108.
This follows [the HTTP/1 service evidence](../RE-002-h1-server-connect-info/README.md).
Hyper, h2 0.3.26 and Axum are MIT. [Cargo.toml](Cargo.toml) and
[Cargo.lock](Cargo.lock) pin the probe including both HTTP protocols,
Tokio 1.53.1 full and tracing 0.1.41 log. The prior Axum lock's
serde_json 1.0.151 and smallvec 1.16.7 were unavailable offline.
This probe uses 1.0.154 and 1.16.6 and system jemalloc with unprefixed
tikv-jemallocator 0.6.0. No dependency source edits.

Rust 1.95.0 ThinLTO, optimization level 3, checked overflow and ten
driver codegen units produce a 456-byte instance in unit 07, with
Box::drop out of line at field +295. [build.sh](build.sh) recompiles
the complete saved post-import LLVM module with LLVM 23.1.5 opt and llc.
Only the cold callsite inlining threshold varies in this stage. Zero
reproduces the 456-byte body. Both 60 and 100 emit the same 489-byte
body, fields, symbols and unwind data. Two driver builds reusing cached
dependencies gave the same post-import digest and selected results.
The compiler never reads the node. These settings demonstrate a sufficient
layout and inlining choice. Exact historical versions, flags and unique
service type remain inferences.

[controls.json](controls.json) retains other unequal bodies. Applying
`-Cllvm-args=-inline-cold-callsite-threshold=60` throughout driver compilation
with ten units produced 333 bytes in unit 07. With [servers.patch](servers.patch)
applied to a scratch copy of probe.rs, `-Ccodegen-units=16 --cfg servers
'--check-cfg=cfg(servers)'` in place of the ten-unit option gives paired
438 and 429 byte instances in units 11 and 12. Each plain/peer pair
differs at nine fixed bytes, every change +32. Unequal extents receive
no aligned target comparison. The verifier rejects a fixed mutation,
shift, omitted field, truncated source and a relocation-only jump change.

## Reproduce

From repository root on Linux x86-64 with the locked crate cache, Rust
1.95.0, system libjemalloc.so, opt/llc 23.1.5, Python 3.14 and Capstone
5.0.7. [validation.log](validation.log) includes the redacted build and
offline results. Set CARGO_HOME to an isolated populated cache if needed.

```sh
p=research/work-items/RE-002-node115-i11389-pair-a
sha256sum artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" --registry
bash "$p/build.sh"
python3 -B "$p/verify.py" --objects --registry
```

Without `--objects`, verification uses stored records. With it, both
positive objects and the zero-threshold control are parsed again.
Registry checks read individual shards. Only scratch under
`work/i11389-pair-a/` is needed. No captured or probe executable runs.

## Results and limitations

Static dependency evidence only. No changes to registry, gates or shared
code. Central make checks belong to the coordinator. The 17,196-byte
caller, vtable targets, complete helper graph and final link remain open.
Next compare the two calls from the poll to `0x2a7c890` with the
Rewind<AddrStream> h2 connection instance.
