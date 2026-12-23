# RE-012 #3921 · Info response tag descriptors

Can independently derived Serde tags account for the complete objects behind
three info-api serializers, including the bytes after their two string slices?

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 45bdeafe4ff102700e1fd6186ba8396f6b380345. Static analysis only.

## Scope and prior work

The technical gap is valid. research/progress.json has info-api identity false.
The [inventory](../RE-015-node115-info-api-data-objects/) links #3921 to data
identity and treats the first eight objects as 32-byte slice pairs. The
[wave 2 serializer comparison](../RE-011-i3921-info-api-json-serializers-wave2-115/)
leaves descriptor references masked. The [vault trace](../RE-012-node115-vault-summaries-response/)
already identifies VaultRelationship, and the [role trace](../RE-012-i11361-user-role/)
covers role selection. This packet adds whole linked descriptor comparisons,
including the ordinal and padding, and checks the full referenced strings.
No candidate interval intersects any of 17,078 data_windows rows checked
across research/data-windows.json and research/data-windows/*.json on this base.
Issue author and live status were unavailable offline.

## Offline replay from repository root

```sh
p=research/work-items/RE-012-node115-m-info-api-b
python3 "$p/replay.py" > work/m-info-api-b.log &&
diff -u "$p/offline.log" work/m-info-api-b.log &&
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Python 3.12.3, Capstone 5.0.7, pyelftools 0.32, GNU ld 2.42,
rustc 1.95.0 (59807616e), Cargo 1.95.0. Requires work/index/node-115-fde.tsv
and cached locked crates. The MIT probe uses Serde derive 1.0.229 and
serde_json 1.0.154. Cargo.lock was resolved offline starting with the
RE-001-node115-pretty-ll-yy lock to retain the cached yanked Serde version.
Replay uses a fresh temporary directory T under work and the sole emitted
info_tags object O. Exact build commands with these substitutions follow.

```sh
cargo +1.95.0 rustc --release --locked --offline -j2 --manifest-path "$p/Cargo.toml" --target-dir "$T" -- --emit=obj -Ccodegen-units=1 -Copt-level=0
ld -shared -Map "$T/map" -o "$T/tags.so" "$O"
```

Only the probe crate uses opt-level 0 to preserve promoted constants erased
by optimization. The shared ELF is a static comparison input with unresolved
external code references. Neither ELF is loaded or executed. To regenerate
the packet data use `python3 "$p/replay.py" --record > "$p/offline.log"`.
make doctor reported no Ghidra. make verify authenticated the artifacts and
imports then stopped at the preexisting tools/elf_index.py packet mismatch.

## Observations

| #115 FDE, exclusive end | First object | Derived enum and variants in ordinal order |
|---|---|---|
| 0x2ed8c30..0x2ed8e75 | 0x6460f28 | VaultRelationship normal, child, parent |
| 0x2ee20a0..0x2ee21bc | 0x64612a0 | FAssetPosition oneWay |
| 0x2ee27b0..0x2ee2b1f | 0x64612c8 | UserRole missing, user, agent, vault, subAccount |

Each address comes from a decoded RIP-relative LEA into rcx in the listed
FDE. records.json preserves instruction bytes, addresses, linked source
placements and target RELATIVE addends. offline.log gives VA, tag, raw
target hex, two referent VAs and the rejected adjacent object VA.
The initial AssetPosition probe failed at +8 (13 versus 14). The slice
at 0x642359 includes the leading F. The first group also differs from
wave 2's PortfolioLinkStatus model in enum and variant strings.

The link map gives nine separate 40-byte input sections, each with two
R_X86_64_64 relocations at +0 and +16. Follow both linked RELATIVE
entries before restoring precisely these eight-byte slots to zero to
recover the compiler input bytes. The result must equal both the original
input section and the complete target file bytes. Independently require
the exact target RELATIVE offsets, types and pinned addends and compare
every pointed-to byte using the linked lengths. No other normalization.
source.bin concatenates those source sections and 12 distinct source
strings. candidates.json supplies separate coordinator rows for 360 + 93
bytes. Adjacent substitutions, ordinal flips, redirected pointers,
wrong relocation type and missing slots all fail per record.

## Inference and limits

The layout agrees with Serde AdjacentlyTaggedEnumVariant, two str pairs
followed by a u32 index at +32 and four padding bytes. The fifth UserRole
object completes the run even though it is absent from the slice inventory.
String extents are logical slices in pooled rodata. Their physical allocation
boundaries and uniqueness are unknown. Payloads are stand-ins. This does
not prove serializer code, original type spelling beyond serialized names,
vtable identity, remaining module data or full equivalence. No gates changed.
