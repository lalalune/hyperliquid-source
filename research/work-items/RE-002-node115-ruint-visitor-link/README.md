# RE-002 · ruint byte conversion, visitors and conversion errors

[Ten FDEs](linked-code.bin) match all 1,184 bytes in Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. At baseline checkout `1be086991fa0c2cfed7c72961074473ba3140f56`, six registered sections gained 59 matching bytes, from 841 to 900. Four unregistered sections add 284 bytes. Static analysis only. Neither the node nor the harnesses were executed.

| Routine | FDEs | Before linking | Exact bytes | Wrong bytes in control |
|---|---:|---:|---:|---:|
| to_be_bytes_vec | 3 | 570 | 594 | 6 |
| FromUintError::fmt | 1 | 66 | 86 | 11 |
| ByteVisitor::visit_bytes | 3 | 307 | 330 | 19 |
| Expected::fmt | 3 | 128 | 174 | 20 |

The [report](linked-comparison.json) preserves individual placements, IDs, complete section hashes and the rejected candidate comparisons. Prior rows are from [wave 2](../RE-002-node115-thinlto-wave2-census/census.json), [wave 4](../RE-002-node115-thinlto-wave4-census/census.json) and [the chrono and uint census](../RE-002-node115-chrono-uint-wave18-census/census.json). New FDEs start at 0x29b0770, 0x43513c0, 0x5b09330 and 0x43ca520.

## Build and placement

The first input is the [wave 3 revm41 scratch build](../RE-002-node115-ruint-text-link/README.md) of [ruint 1.20.0](RUINT-LICENSE-MIT). The conversion error formatter appears in the alloy-eip7702 0.6.3 object. The [MIT notice](ALLOY-EIPS-LICENSE-MIT) comes from the [repository revision in its published crate](https://github.com/alloy-rs/eips/blob/6e469eff444ae73b07dc7c93536db0948f480cfe/LICENSE-MIT). For the second input I set ruint to 1.20.0 in a scratch [w3cs harness](../RE-002-node115-thinlto-wave3-census/w3cs/Cargo.toml). Cargo 1.95.0 update --offline -p ruint --precise 1.20.0 removed a rand dependency edge and a chacha20 dependency edge. The [manifest](Cargo.toml.patch) and [lock](Cargo.lock.patch) patches preserve the resolved inputs. Other sources include [serde_core 1.0.229](SERDE-CORE-LICENSE-MIT) and [Rust 1.95.0](RUST-LICENSE-MIT).

Each prior section must agree with the original source hash, target hash and full FDE extent. For discovery only, exclude source relocation fields in equal-length FDE candidates. The three byte conversions use named allocation and error helpers. FromUintError::fmt needs three Debug vtables. Their source layouts and possible method pointers admit 24, five and 50 candidates respectively. A single triple has consecutive 32-byte layouts in reverse field order. Of the 50 raw Overflow occurrences, only one is eight-byte aligned with nonalphabetic boundaries at each end.

The visitor's 32-byte Expected vtable has ten candidate copies. Use their RELATIVE method pointers to find ten candidate Expected::fmt bodies. First exclude every candidate and measured FDE from the scratch copy of .text used to find outside references. Scan for RIP-relative LEA, indirect call and direct branch patterns. These patterns support placement hypotheses without proving complete decoding.

The message about big-endian binary data occurs once. The 256-bit constant occurs 363 times. One copy has twelve outside address references. All others have at most one. Two GOT slots point to one Display body. The [earlier serializer packet](../RE-002-node115-ruint-serde-link/README.md) uses the slot with outside indirect calls for u64. The usize formatter uses the other. These placements apply unchanged to all ten candidate bodies. Three match, and the remaining seven differ by two to four bytes each. Their failures are retained.

For each visitor, use the closest qualified vtable method and the invalid_length helper reached from the closest outside reference to a matching callee. Including all ten vtables, using the nearest callee without outside references and selecting the other Display slot leaves 18 wrong bytes. Changing each field to the next candidate or shifting unique placements by eight bytes rejects all ten FDEs with 56 differences. The final unmasked comparisons include all 13 PC32, 13 GOTPCREL and three PLT32 fields. No measured displacement is used for placement. Displayed ThinLTO names omit the numeric suffix after full symbol resolution. These results leave other serialization methods and whole-dependency identity open.

## Offline replay

Follow the [preceding wave 3 build](../RE-002-node115-ruint-text-link/README.md#offline-replay) through Cargo, retaining the same shell variables and offline cache. The original cache also needs the w3cs packages. Use Python 3.11+ with pyelftools 0.33.

```sh
set -e
packet=$r-ruint-visitor-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
cp -r "$r-thinlto-wave3-census/w3cs" "$tmp/w3cs"
patch "$tmp/w3cs/Cargo.toml" < "$packet/Cargo.toml.patch"
patch "$tmp/w3cs/Cargo.lock" < "$packet/Cargo.lock.patch"
python3 - "$original" "$tmp" "$cache" <<'PY'
from pathlib import Path
import sys,tomllib
root,tmp,index = sys.argv[1:]
cache = Path("registry/cache")/index
manifest = tomllib.loads((Path(tmp)/"w3cs"/"Cargo.lock").read_text())
for pkg in manifest["package"]:
    crate = pkg["name"]+"-"+pkg["version"]+".crate"
    src = Path(root)/cache/crate
    dest = Path(tmp)/"cargo"/cache/crate
    if src.exists() and not dest.exists():
        dest.symlink_to(src.resolve())
PY
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --offline --locked --release \
  --manifest-path "$tmp/w3cs/Cargo.toml" --target "$target" --target-dir "$tmp/cs" -j 3
python3 -B "$packet/rebuild.py" \
  "$tmp/w3/$target/release/deps" "$tmp/w3_revm41/Cargo.lock" \
  "$tmp/cs/$target/release/deps" "$tmp/w3cs/Cargo.lock"
```

Two independent target directories reproduced these outputs.

```text
5440071028dad67a642ddf7409c6e8a7a890d79e9cfe4b5efdb9e2eb06ac55ba  linked-code.bin
3a36320d54cb73a6cebfdd4d12fb6ebf778ee4d2b8cb85aeaae6f0a9f2466247  linked-comparison.json
```
