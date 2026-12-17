# RE-002 #3929 · blst Pippenger partitioning in node #115

Linux x86-64 foundation / vendored-crates. Base `0c37eee98081b1c3fe9656bb2b119c95d334ada4`.
ELF SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses below are ELF virtual addresses. Only published crate builds ran.

## Result for integration

Can the 56 differing bytes of `node115-ovf-vendor-1615c90` be derived from the rebuilt
Rust object's own relocations and independently identified target destinations?
Yes. Candidate replacement [breakdown.bin](breakdown.bin) covers
`[0x1615c90,0x1615f1e)`, offset zero, 654 bytes, SHA-256
`8941a71ccc668d0321ca6260c84fac809ce0548136888a778ce8a63f92dd683e`.
The 0.3.17 object reproduces overflow census record 21's unlinked SHA-256
and all relocation tuples. Equality rises from 598/654 to 654/654 using
seven PC32 and seven GOTPCREL computations, no masks. This upgrades one
existing comparison and adds zero distinct covered bytes. No registry or gate edits.

## Evidence

[Offline log](offline.log) includes raw relocation results, versions, caller
instructions and controls. The vendor inventory names two files and build
provenance gives two occurrences starting at file offset 0x4346ab. Both
version fields are null. The ELF confirms the two paths and eleven relative
pointers to them. Two lib.rs coordinates agree with the lazy pool context
in RE-012-blst-threadpool-115. Seven of nine pippenger.rs locations are
used by this helper. The two macro invocation locations are outside this proof.
The seed catalogue has no address seeds.

The verifier cross-checks indexed .eh_frame records against the ELF's actual
CIE back pointers, signed PC-relative starts and ranges. Capstone covers all
177 instructions in the helper and checks all 29 direct branch destinations
against decoded boundaries. For PC32 it follows each object location's file
relocation, verifies src/pippenger.rs and selects a unique target location by
vendored path, length, line and column. For GOTPCREL it maps each rustc panic
symbol to a specified target stub, checks that stub's message and encoded
length and finds its unique relative slot in .got. It computes destination
plus addend minus field VA in the rebuilt section before comparison.
No target operand is copied. Flipping bit zero at +0x52 fails comparison.

Two caller FDEs at 0x1616e90 and 0x1618070 contain calls at 0x1616fd6
and 0x16181b9. Each checks RBX against 32 and RBP before the call.
On fallthrough the BSR and ADC sequence computes bit length minus three
below 8192, minus four otherwise. RDI points into the stack, RSI comes from
R14, RDX holds that window and RCX comes from RBP. This agrees with
0.3.17 src/pippenger.rs lines 165 and 230, interpreting RBX as point count,
RBP as worker count and R14 as bit count. The two callers separately reference
P1 and P2 scratch sizing twice each and native mult once each via six GOT
calls. The verifier checks all four native destinations against complete FDE
hashes in RE-002-node115-blst-server-link. These are edges in the same
callers, not a claim that the partition path executes every native call.

## Reproduction

From repository root with Python, Capstone, pyelftools, GNU ar, a C compiler,
rustc and Cargo as in the log. For an empty cache first obtain the two
Apache-2.0 crates and locked build dependencies. The archive pins in verify.py
bind the published Cargo.lock files and sources. Their .cargo_vcs_info.json
revisions are e7f90de551e8df682f3cc99067d204d8b90d27ad (0.3.16) and
54e6e55674722fc2797ebb4bbb71b26d881eb4b8 (0.3.17).

```sh
set -e
P=research/work-items/RE-002-node115-dep-vendored-crates-blst-proof
mkdir -p work/blst
for v in 0.3.16 0.3.17; do
  f=blst-$v
  curl -fsSL https://static.crates.io/crates/blst/$f.crate -o work/blst/$f.crate
  grep -oE '[a-f0-9]{64}' "$P/verify.py" | grep -Fx "$(sha256sum work/blst/$f.crate | cut -d' ' -f1)"
  tar -C work/blst -xf work/blst/$f.crate
  (cd work/blst/$f && RUSTFLAGS="-C overflow-checks=yes" cargo +1.95.0 build -j2 --release --locked)
done
```

For offline replay with the archives and Cargo cache present, the verifier
uses fresh extraction and build directories and adds --offline. Run from root.

```sh
set -e
P=research/work-items/RE-002-node115-dep-vendored-crates-blst-proof
python3 "$P/verify.py" > work/blst/replay.log
cmp "$P/offline.log" work/blst/replay.log
cmp "$P/breakdown.bin" work/blst/breakdown.bin
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

## Negative results and limits

With the same release flags and its own lock, 0.3.16 produces 740 bytes
and 26 relocations. Its loop lacks 0.3.17's window > 3 and wnd > 1 guards.
The comparison distinguishes these builds without isolating a single cause.
Exploratory 0.3.17 extraction also failed. Exporting breakdown alone gave
890 bytes and a private inline-never helper with two guarded slice callers
gave 660 bytes with different register allocation. Neither supplied proof bytes.

0.3.17 is a compatible source candidate. Local changes elsewhere, equivalent
revisions, exact node lock, feature set and build flags remain open. The
target layout is an input. Panic dispatch beyond the three stubs, indirect
control flow, whole callers, worker closures and private node consumers remain
unqualified here. Next trace the tile worker closures to native tile symbols.
