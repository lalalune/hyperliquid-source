# RE-001 · Node #115 L1Map lookup and bulk construction references

Foundation utilities #3906. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Registry at `8ac839dff29b781b202f197b1ea51fc7bf0ed6f7`.
Can separate functions and imports predict the operands of the production
[lookup](../RE-001-node115-foundation-map-lookup/) and
[bulk construction](../RE-001-node115-foundation-map-bulk/) functions?

| Family | Compared | Improved | Before | After | Bytes | Placed |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Lookup, entry and insertion | 100 | 96 | 88,489 | 90,021 | 91,631 | 388 |
| Bulk construction | 105 | 105 | 41,127 | 42,627 | 44,169 | 381 |
| Total | 205 | 201 | 129,616 | 132,648 | 135,800 | 769 |

Two complete functions agree without masks. At 0x3cc6540 (296 bytes) and
0x3ceacb0 (292 bytes) the memcmp field at +59 uses 0x64dfb50. Their
+220 direct fields use 0x4555250 and 0x45578e0 respectively. The two
search helpers span 509 and 492 bytes. The lookup layout cannot resolve
get versus get_mut. The registry gains 3,032 matching positions across
existing intervals. Four unchanged trials stay on their original sources.
No new coverage or identity gate change.

## How the predictions were made

1. The [offline build](build.sh) compiles the existing Rust probes and
   production library with Rust 1.95.0. For each original unlinked body,
   group all compiler sections with that SHA-256 and ordered relocation
   geometry before choosing any destination. External symbols must agree
   across this entire group. An internal prediction requires agreement on
   the operation, helper bytes and helper relocation geometry. This can
   include layouts that an earlier comparison rejected after following
   the calls. No selected layout name decides an operand.
2. Use the [separate dependency bindings](../RE-002-node115-thinlto-external-slots-link/bindings.json)
   for 272 unwind calls and 441 GOT references. Check the unwind PLT name,
   memcmp import and three relative GOT destinations against the ELF.
3. Read two calls each in 22 remove and 82 tree construction functions.
   These separate [demotion](../RE-001-node115-foundation-map-demotion/)
   and [promotion](../RE-001-node115-foundation-map-promotion/) records
   agree on a single 1 MiB address region per operation and caller region.
   The vector collector region connects each removal group to a builder
   group. All addresses below are virtual addresses shifted right by 20.

| Parent | Vec collector | Deque search | Tree builder | Short sort |
| --- | --- | --- | --- | --- |
| 0x2d | 0x23 | 0x24 | 0x23 | 0x26 |
| 0x3c | 0x3d | 0x45 | 0x38 | 0x43 |
| 0x4d | 0x5b | 0x57 | 0x51 | 0x53 |

4. The [replay](rebuild.py) excludes the 205 measured starts from the
   candidate index. Scan complete .text FDEs in the predicted region,
   filtering on size and the four unmasked leading bytes. Zero only
   the helper's compiler relocation dwords. Propose a destination only
   on a single match. This is a placement hypothesis. No code identity
   credit accrues to helpers. The earlier experiments identified the
   parents and helpers by following actual edges. This replay checks
   placement on that fixed population, without a blind discovery claim.
5. Freeze all plans before comparing parent operands. Use destination
   minus field address minus four, little endian. Of 59 direct proposals,
   13 searches, 10 vector collectors, 11 tree builders and 22 short sorts
   succeed. Retain every failed proposal in [comparison.json](comparison.json)
   including the raw attempted body. For [placed.bin](placed.bin) leave
   all 899 unresolved fields at compiler zero. The independent
   [tests](../../../tests/test_map_function_references_115.py) undo every
   placement, reproduce the masks and reject all 769 shifted operands.

## Negative results and limits

| Parent | Offset | Predicted | Observed | Differing offsets |
| --- | ---: | --- | --- | --- |
| 0x3cd6e10 | 171 | 0x3dba1f0 | 0x3dbf930 | 171, 172 |
| 0x2da2170 | 181 | 0x23a29f0 | 0x23a23e0 | 181, 182 |
| 0x4db06f0 | 181 | 0x5157d00 | 0x5162960 | 181, 182, 183 |

The actual callee can differ even when only one local function has
the expected shape. The failed vector and tree guesses remain open.
Other gaps include cleanup calls, duplicated searches, drift sorts,
bounds data, helper internals, unwind bytes and nominal private types.

Both historical JSON comparisons initially failed. Both fresh compiler
blobs reproduce the archived 274,349 bytes. After the placement comparison
the replay independently runs both old experiments and compares all 570
records including rechecks. The [metadata differences](metadata.json)
are Rust hash and ThinLTO suffixes plus four renamed prior registry IDs
at unchanged addresses. No body, target, field, binding or control result
is normalized for this comparison. [Previous entries](previous.json)
retain the old masks. Registry evidence continues to identify the
original experiments, with placement and source fields pointing here.
New work is MIT. Earlier code and dependencies keep their licenses.

## Offline reproduction

Use a fresh output path under work/. The [log](offline.log) records
two builds, original negative checks and the synthetic Rust tests.
The compiler drivers and captured node are never executed.

```bash
export PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=.:tools
p=research/work-items/RE-001-node115-map-function-references
out=work/3906-map-refs
mkdir -p "$out"
git show 8ac839dff29b781b202f197b1ea51fc7bf0ed6f7:research/byte-windows.json > "$out/active.json"
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" "$out/repeat"
python3 -B "$p/rebuild.py" "$out/repeat" "$out/active.json"
python3 -B -m pytest -q --tb=short tests/test_map_function_references_115.py
CARGO_TARGET_DIR="$PWD/$out/cargo-tests" cargo +1.95.0 test -j2 --offline --locked --manifest-path src/node115-base/Cargo.toml --test map_bulk --test map_search
make verify catalogue-check
```
