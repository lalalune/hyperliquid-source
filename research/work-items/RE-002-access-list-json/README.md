# RE-002 · Serde JSON access-list entries in #115

Issue #11387 / #3929, foundation allocation, vendored-crates dependency.
Linux x86-64 node #115, artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 6b159483d3. ELF virtual addresses, exclusive ends.

## Evidence

The [previous comparison](../RE-002-i3929-harness-same-extent-wave3/)
assigned one 177-byte candidate to both entries. Its tail passes the value
first. At +114 both targets instead pass the serializer in rdi and the
value in rsi. Does the value select a sequence writer?

At 0x2989c9c and 0x2989cc2 in 0x2989ad0, the key pointers are
0x601908 (accessList, 10) and 0x601912 (blobVersionedHashes, 19).
Their calls reach 0x262d7e0 and 0x25ac080 respectively. At 0x22cf8e6
and 0x22cf910 the writer at 0x22cf880 uses address (0x5ea883, 7)
and storageKeys (0x5ea94d, 11), reaching 0x25b65a0 and 0x25ac080.
[Records](records.json) include the instructions, target FDEs and all
object fields. This is a bounded caller check.

| Entry and inferred value | Raw | Outside fields | Tail at +129 | Element calls |
|---|---:|---:|---|---|
| [0x25ac080,0x25ac131) Vec of B256 | 138/177 | 137/137 | 0x25383b0 | 0x298c550 |
| [0x262d7e0,0x262d891) Vec of AccessListItem | 137/177 | 137/137 | 0x25777e0 | 0x22cf880 |

## Implementation and comparison

The independent [consumer](main.rs) retains real Serialize and collect_seq
specializations. The [build](build.sh) reuses the MIT BoundedWriter model
from [the sequence packet](../RE-002-i3929-json-bounded-seq-p10/harness/src/main.rs),
attributed there to jsonrpsee-core 0.24.7. The [lock](Cargo.lock) selects
alloy-eip2930 0.2.3, alloy-primitives 1.6.1 and Serde 1.0.228.
Both object entries have identical bytes before placement. Separate
STT_FUNC symbols and their +130 relocations distinguish them. The actual
207-byte collect_seq bodies match at 173 and 171 raw bytes respectively,
171/171 outside fields in each. Swapping those two bodies fails. Each
has two references to its element serializer. The item serializer has
both field literals and calls the corresponding map entry specializations.
The address entry also matches at 140/177 raw. These three previously
registered helpers get no additional credit. Only the two existing HSE3
entries are replaced, preserving both original comparisons.

Each entry masks ten actual four-byte PC32, PLT32 or GOTPCREL fields
with addend -4. The verifier checks the comma, colon, panic literal,
and serde_json/src/ser.rs line 641 column 42 at 0x6433b98. Directory
prefixes differ. GOT slots 0x64e13c8 and 0x64df730 resolve to 0x5c54780
and 0x1680e60. Their bodies remain unchecked. No vtable edge occurs
in either entry. CFI programs agree after stripping trailing zero nops.
Neither target has an LSDA. Full CIE and linked layout remain open.

## Reproduce

Run from the repository root with Linux x86-64, rustc 1.95.0
(59807616e, LLVM 22.1.2), Python 3.12.3, pyelftools 0.33, cached
locked dependencies and fresh work/access-115 subdirectories.
The offline release builds use opt-level 3, overflow checks, ThinLTO,
16 codegen units and saved objects. No executable is run.

```sh
p=research/work-items/RE-002-access-list-json
bash "$p/build.sh" c
bash "$p/build.sh" d
python3 "$p/verify.py" c d >work/access-115/replay
diff -u "$p/offline.log" work/access-115/replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/register.py"
```

Use verify.py c d --write to regenerate the object pool and records.
register.py --apply replaces the existing entries through the registry
helper. [Offline log](offline.log) columns give variant, VA, object and
target lengths, raw and fixed equal bytes, and qualification. None means
unequal extents. Two independent builds must agree for every variant.
Controls remove each field separately, shift each target one byte either
way, and invert one bit at every unmasked byte.

## Results and limitations

With LLVM inline threshold 100 on the consumer, both entries and both
sequence writers qualify together. Default inlining keeps the entries
but expands the hash sequence to 372 bytes and the address entry to 272.
The threshold is a probe setting. serde_json 1.0.152 and 1.0.154 both
match including the panic position. Removing raw_value from 1.0.154
shortens both entries to 142 bytes while both sequence writers still
qualify. This supports the feature without selecting an exact release.

At threshold 100 the item serializer is 224 vs 462 bytes, hash serializer
109 vs 239, escaped string helper 313 vs 295 and write_all 314 vs 344.
Their identities remain provisional. No gate change. Next check the
inlined opening-brace write in 0x22cf880 against the writer limit and
reserve branches with a separate consumer crate.
