# RE-002 #3929. Hyper connector cleanup across a resolver suspension

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component foundation, dependency rust-core. The question is why the
three complete 257-byte `HttpConnector::call` closure cleanups in the
[first harness census](../RE-002-i3929-harness-same-extent-census/)
read a different state byte in the old probe.

## Binary evidence

At ELF virtual addresses `0x15a9c50`, `0x174d9c0` and `0x2aa31b0`,
the instruction at +7 is `0f b6 87 98 0e 00 00`. It loads a byte at
+0xe98. The previous compiler section loads from +0xd38. Positions
10 and 11 were the only differences outside twelve compiler fields
per function. The new section gives 217 of 257 bytes directly at each
address, up from 215. All 209 bytes outside the fields now agree.
Only these three complete .text FDEs match the unplaced section.

The [report](records.json) gives every displacement offset, prior and
current raw differences, compiler digests and call targets. The code
checks all four URI cleanup sites and the DNS and TCP cleanup sites in
each copy. It also checks the shared Arc release GOT slot, the
panic-in-cleanup slot and the PLT binding to `_Unwind_Resume`.

| Parent | URI | DNS | TCP |
| --- | --- | --- | --- |
| 0x15a9c50 | 0x15ab130 | 0x15a9730 | 0x15a8900 |
| 0x174d9c0 | 0x174dd00 | 0x174d750 | 0x174ccc0 |
| 0x2aa31b0 | 0x2aae2f0 | 0x2a9ded0 | 0x2a938c0 |

## Controlled source changes

Start with the pinned, licensed Hyper 0.14.16 crate and the
[connector patch](../RE-002-i3929-p01-hyper-fork-client/harness/hyper-fork.patch).
The [probe](probe.rs) retains the real connector service call, setter
and map override methods. In the late variant the URL string is
constructed immediately before `ConnectingTcp::new`, after address
resolution. Cross this one-line move with the existing
[field-order patch](../RE-002-i3929-p01-hyper-fork-near/field-order.patch).

| URL constructed | Remote fields | Parent bytes | Qualifying parents | Local TCP cleanup bytes |
| --- | --- | ---: | ---: | ---: |
| Before resolution | Original patch | 158 | 0 | 491 |
| Before resolution | Reordered | 158 | 0 | 498 |
| After resolution | Original patch | 257 | 3 | 491 |
| After resolution | Reordered | 257 | 3 | 498 |

Moving the conversion changes what must be kept across the suspension
in this probe. Both late profiles give the same 257 compiler bytes.
The parent alone cannot determine the field order. The fork source,
timing of the conversion and original dependency versions remain
inferred. The older 257-byte candidate came from a different build.

The 375-byte DNS helper, 179-byte URI cleanup and 107-byte Arc release
qualify in the same build. The 267-byte Arc mutation and 493-byte clone
also qualify, with compiler references to the same Arc release and
clone symbols. The local TCP cleanup misses the 533-byte extent in all
four profiles. The 533-byte compiler section from the separate
[near census](../RE-002-i3929-p01-hyper-fork-near/) qualifies at the
three TCP destinations. This leaves same-build child closure open.
No additional windows are counted for these checks.

All 36 fields across the three comparisons remain unplaced. The pooled
[binary](bodies.bin) contains the original compiler section with zero
field bytes. Direct equality totals 651 of 771 bytes, with 627 of 627
outside the fields. No fully equal function or gate is claimed.

## Reproduction

Use Linux x86-64, Rust 1.95.0, Python 3.14, pyelftools 0.33, GNU patch
and a populated offline Cargo cache. From the repository root, run

```sh
set -eu
p=research/work-items/RE-002-node115-hashbrown-hyper-resolver
(cd "$p" && sha256sum -c MANIFEST.sha256)
h=research/work-items/RE-001-node115-wave20-unattributed-a-census/harness/thinlto_w2b
mkdir -p work
build=$(mktemp -d "$PWD/work/hyper-resolver.XXXXXXXX")
CARGO_TARGET_DIR="$build" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
    --release --offline --locked --target x86_64-unknown-linux-gnu --manifest-path "$h/Cargo.toml"
archive=$(find "${CARGO_HOME:-$HOME/.cargo}/registry/cache" -name hyper-0.14.16.crate -print -quit)
python3 -B "$p/rebuild.py" "$build" "$archive"
```

The script checks the archive against SHA-256
`b7ec3e62bdc98a2f0393a5048e4c30ef659440ea6e0e572965103e72bd836f55`,
the two original patches and the locked dependency harness. Hyper is
compiled with the full feature set. The Rust probe uses 16 codegen
units, optimization level 3, overflow checks and ThinLTO. Only saved
object sections are analyzed. Neither the probe executable nor the
captured node runs. The [offline log](offline.log) includes controls
for individual non-field bit flips, omitted fields and shifted extents.
