# RE-008 #3926 consensus batch second lookup, part-consensus-10

Linux AMD64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The earlier RE-008-node115-batch-floor-source and RE-008-block-batch-filter-115
packets describe both probes. The std-only crate's src/lib.rs previously
collapsed them into one stable snapshot. This change implements the omitted
decision in collect_with_lookup and routes collect through it. Known tree/ring
lookup, round projection and suffix minimum stay unchanged. No external Cargo
dependencies. tests/batch_oracle.rs gains a scripted membership regression.

## Evidence

Observed in the digest-checked ELF using pyelftools 0.32 and Capstone 5.0.7.
The verifier reads the indexed FDE records directly in .eh_frame and decodes
both extents (78 driver instructions and 438 filter instructions). The call at
0x231b71c targets 0x2705af0. The two 16-byte halves from stack +0x688
are staged at +0x70 and later +0x90. Both ring probes call 0x24c5ba0.
Tree comparisons use length 32 and the same indirect slot (0x64dfb50).

* First equality edges at 0x2705c9a and 0x2705cf3 reach 0x2705dc0.
  They can reach the output store 0x2705e3d or skip it at 0x2705e32.
* On miss the increment and conditional move precede the unsigned threshold
  branch 0x2705d55. Equality enters 0x2705f00. Below threshold falls into
  0x2705d5b.
* Second equality edges at 0x2705f9d and 0x2705fea target that same
  0x2705d5b cleanup. All normal paths from there reach the loop latch
  0x2705b72 before any output store or wrapper call. The second ring miss
  falls through to 0x2705ff0 and reaches 0x2786870 at 0x2706020.

The CFG check walks both conditional successors until a named effect,
assuming calls return. Tree inequality can continue searching and hit later.
The interpretation of zero as ring hit and the certificate sentinel follows
the two predecessor packets. The five-input Rust test requests eight probes,
two verifications and two outputs. In particular a miss then hit at equality
suppresses both verification and certificate emission. Scripted changes
exercise a branch, without establishing native map mutation or concurrency.
Verification is a predicate boundary. No target execution, allocator, unwind,
signature, compiler identity, new byte registration or gate claim.

## Replay

Run from the repository root with Python 3.11+ and Rust 1.95.0.

```sh
p=research/work-items/RE-008-node115-part-consensus-10-proof
s=src/node115-consensus-batch-floor
mkdir -p work
python3 "$p/verify.py" >work/replay10
sed "s/^src\/lib.rs d7769fdd7652732e0c6ea7350896f910ef171bba093da85930e9d3bd0866024e$/src\/lib.rs ec18310fd49d276ed5a4a7f48e96063542c1372a8a7172e4a3f04424018f069f/" "$p/offline.txt" | cmp - work/replay10
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 fmt --manifest-path "$s/Cargo.toml" --check
for flag in '' --release; do
  cargo +1.95.0 test --offline --locked -j2 --manifest-path "$s/Cargo.toml" --target-dir work/build10 $flag
done
cargo +1.95.0 clippy --offline --locked -j2 --manifest-path "$s/Cargo.toml" --target-dir work/build10 --all-targets -- -D warnings
```

offline.txt retains selected instructions and both CFG runs. In memory the
verifier redirects the second ring equality displacement to 0x2705dc0.
The unexpected write path must be detected before running the Rust test.
checks.txt records the two test profiles and a separate expected failure
from deleting the recheck in a scratch copy with the following commands.

```sh
mkdir -p work/mut10/{src,tests}
cp "$s"/Cargo.* work/mut10/
cp "$s"/tests/batch_oracle.rs work/mut10/tests/
sed '/&& !contains(&item.hash)/d' "$s/src/lib.rs" >work/mut10/src/lib.rs
cargo +1.95.0 test --offline --locked -j2 --manifest-path work/mut10/Cargo.toml --test batch_oracle second_hit_discards_certificates_and_skips_verification -- --exact
```

The integrated Rust module retains the ring bounds checks alongside the second membership probe. The original log records the source before that merge. The replay command changes only that digest in the expected stream and checks all instructions, branches, controls and test results unchanged.
