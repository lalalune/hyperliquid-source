# RE-002 · SHA-2 dispatch, digest and HMAC

[Eleven complete functions](linked-code.bin) match all 13,351 bytes in Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Eight previously unregistered FDEs account for 11,690 bytes. The three earlier digest and HMAC sections improve from 1,533 to 1,661 matching bytes. [The report](linked-comparison.json) records both source builds, all 51 relocation fields, section hashes, output offsets and negative results. Static analysis only at baseline checkout `1be086991fa0c2cfed7c72961074473ba3140f56`. Neither node nor the resulting test harness was run.

| Start | Routine | Matched bytes |
|---|---|---:|
| 0x159eb70 | digest finalize_fixed_core | 348 |
| 0x15b40a0 | SimpleHmac finalize_into | 597 |
| 0x15b4550 | SimpleHmac finalize_into_reset | 716 |
| 0x5c5f500, 0x5c5f520 | AVX2 cpuid_count and cpuid | 54 |
| 0x5c63240 | xgetbv for SHA-512 | 13 |
| 0x5c63e10 | SHA-512 x86 compress | 165 |
| 0x5c63ec0 | xgetbv for SHA-256 | 13 |
| 0x5c63ed0 | SHA-256 compress256 | 11,391 |
| 0x5c66b50, 0x5c66b70 | SHA-NI cpuid_count and cpuid | 54 |

## Dependency experiment

The original [wave 3 harness](../RE-002-node115-thinlto-wave3-census/w3_revm41/Cargo.toml) with cpufeatures 0.2.17 emitted an 11,254-byte compress256 section. No FDE has that length. A GOT-addressable 11,391-byte function shares the software compression code and branches to the [earlier SHA-NI match](../RE-002-node115-p256-keccak-sha2-link/README.md). Its entry path calls two CPU queries and performs four XGETBV checks.

I compared the published x86 feature detection code in cpufeatures 0.2.9 through 0.2.16 against those observations. Through 0.2.12 the macro checks the XMM state for these features without a cold initialization helper. Versions 0.2.13 and 0.2.14 have the helper, and 0.2.15 removes those XMM checks. I selected 0.2.12 for a bounded build test. The [included source archive](cpufeatures-0.2.12.crate) is the original [crates.io package](https://static.crates.io/crates/cpufeatures/cpufeatures-0.2.12.crate), SHA-256 `53fe5e26ff1b7aef8bca9c6080520cfb8d9333c7568e1829cef191a9723e5504`, checked against the crates.io index. The historical lockfile remains unknown.

Cargo resolved the earlier version in scratch copies of two existing locked manifests. The change to the wave 3 lock was confined to the cpufeatures version, checksum and dependency reference. That single build produced all eleven sections. The independent comparison combines the three caller sections from the original wave 3 lock with eight functions from an [sv2](../RE-002-node115-thinlto-std-vendor-census/sv2/Cargo.toml) sha2-only build using 0.2.12. Both comparisons require identical original section hashes, field destinations and linked bytes. The report records the lock digests. The compiled material comes from [sha2 0.10.9](SHA2-LICENSE-MIT), [cpufeatures 0.2.12](CPUFEATURES-LICENSE-MIT), [digest 0.10.7](DIGEST-LICENSE-MIT), [hmac 0.12.1](HMAC-LICENSE-MIT), [block-buffer 0.10.4](BLOCK-BUFFER-LICENSE-MIT) and [Rust 1.95.0](RUST-LICENSE-MIT).

## Placement and controls

The SHA source functions have equal-sized FDE candidates after excluding only their own source relocation fields for discovery. Each dispatcher and each cpuid wrapper has one match. Four xgetbv FDEs fit the same source. Choose the preceding occurrence adjacent to the corresponding SHA-256 dispatcher or SHA-512 AVX2 function. The software SHA-512 and hardware SHA routines each have a unique match outside their object fields. Those helper lookups add no new credit.

Each dispatcher references one initialized 0xff byte. There is one run of exactly two such bytes in .data, at 0x64fe3f8. Assign them by the order of the two dispatchers. Reversing the assignment leaves five incorrect bytes. The two flags have identical initial contents, so only the resulting code comparison discriminates the layout. The SHA-256 GOT slot follows from the unique RELATIVE pointer to its matching FDE. The digest finalizer and both HMAC callers reference that same source symbol. The initial SHA-256 state occurs once at 32-byte alignment. The earlier of the two equal line and column records for each SHA-2 panic location belongs to this caller group in the tested layout.

The final comparisons are unmasked. The script calculates 18 GOTPCREL, 18 PLT32 and 15 PC32 displacements from the source and independent placements. It does not read the original displacement to place a field. Selecting alternate addresses, shifting fixed placements by eight bytes, or flipping one bit in a function with no fields rejects all eleven comparisons with 69 byte differences. The experiment does not identify the original complete Cargo graph, resolve all SHA functions or establish whole-ELF equivalence.

## Offline replay

Run from the repository root with Rust 1.95.0, the existing cached crates.io packages and index, and pyelftools 0.33. Only the two scratch manifests go through a Cargo update. Use a fresh scratch directory to keep the original cache and locks intact.

```sh
set -e
r=research/work-items/RE-002-node115
packet=$r-sha2-dispatch-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/sha2-dispatch.XXXXXXXX")
h=$r-thinlto-wave3-census/w3_revm41
cp -r "$h" "$tmp/w3_revm41"
cp -r "$r-thinlto-std-vendor-census/sv2" "$tmp/sv2"
cache=index.crates.io-1949cf8c6b5b557f
original=${CARGO_HOME:-$HOME/.cargo}
export CARGO_HOME="$tmp/cargo"
mkdir -p "$CARGO_HOME/registry/cache/$cache"
ln -s "$original/registry/index" "$CARGO_HOME/registry/index"
python3 - "$original" "$tmp" "$cache" <<'PY'
from pathlib import Path
import sys,tomllib
root,tmp,index = sys.argv[1:]
cache = Path("registry/cache")/index
for name in ("sv2","w3_revm41"):
    manifest = tomllib.loads((Path(tmp)/name/"Cargo.lock").read_text())
    for pkg in manifest["package"]:
        crate = pkg["name"]+"-"+pkg["version"]+".crate"
        src = Path(root)/cache/crate
        dest = Path(tmp)/"cargo"/cache/crate
        if src.exists() and not dest.exists() and crate!="cpufeatures-0.2.12.crate":
            dest.symlink_to(src.resolve())
PY
cp "$packet/cpufeatures-0.2.12.crate" "$CARGO_HOME/registry/cache/$cache/"
for name in sv2 w3_revm41; do
  cargo +1.95.0 update --offline --manifest-path "$tmp/$name/Cargo.toml" \
    -p cpufeatures@0.2.17 --precise 0.2.12
done
target=x86_64-unknown-linux-gnu
for name in original single; do
  manifest=$h/Cargo.toml
  if [ "$name" = single ]; then manifest="$tmp/w3_revm41/Cargo.toml"; fi
  RUSTFLAGS='-C save-temps' cargo +1.95.0 build --offline --locked --release \
    --manifest-path "$manifest" --target "$target" --target-dir "$tmp/$name" -j 3
done
CARGO_PROFILE_RELEASE_LTO=false cargo +1.95.0 build --offline --locked --release \
  --manifest-path "$tmp/sv2/Cargo.toml" --package sha2@0.10.9 \
  --target "$target" --target-dir "$tmp/alternate" -j 3
deps=$target/release/deps
python3 -B "$packet/rebuild.py" "$tmp/original/$deps" "$tmp/alternate/$deps" \
  "$tmp/sv2/Cargo.lock" "$tmp/single/$deps" "$tmp/w3_revm41/Cargo.lock"
```

The wave 3 harness emitted unused import and unnecessary mutability warnings. The single-build comparison passed alongside both a fresh and a separately archived original wave 3 build and two independent SHA archive builds.

```text
493f44beb35bfb1609b24629dae193f09de87d1b292883f1a202cf09124acb03  linked-code.bin
4bc62e18c50b8874d9586a9e641d9190a6044a88a09117ecb3c5802d92faa1a0  linked-comparison.json
```
