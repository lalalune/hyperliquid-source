# RE-001 #3906 · Vault map readers at 0x27db300

Foundation, Linux x86-64 node #115, ELF virtual addresses in
`artifacts/node/115/hl-node`. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline ae3bb706cf6b48520a6267a7dc8f3f0d18bb0426. Static comparison only.

Can the same implementation of the 208-byte address/vault row account for
both MessagePack sequences, JSON tuples and JSON objects?

## Evidence

All four readers call 0x2da9330. Its comparisons use 16 bytes and another
four at +16 with the next key at +0xd0. The growth slot at 0x64e6928
points to 0x43bc670. Both MessagePack paths clamp the row count to
0x13b1 (floor of 1 MiB / 208). The JSON paths grow from empty.
The following half-open ranges are complete FDEs checked against post-ThinLTO
STT_FUNC lengths. The call site is inside the indicated dispatcher FDE.

| Access | Dispatcher / direct call | Reader range | Element or value | Raw equal | Outside relocations |
|---|---|---|---|---:|---:|
| JSON object | 0x2d8ad00 / 0x2d8af35 | 0x27cd4f0..0x27cd7c0 | 0x1dba750 | 644/720 | 640/640 |
| MessagePack array | 0x1972980 / 0x1972b63 | 0x27db300..0x27db6cd | 0x1afa960 | 898/973 | 897/897 |
| JSON sequence | 0x2d8ad00 / 0x2d8adf1 | 0x27df140..0x27df3bd | 0x1de63f0 | 571/637 | 569/569 |
| Byte iterator | 0x1972980 / 0x1972e78 | 0x2807fa0..0x280839a | 0x264a5d0 | 935/1018 | 934/934 |

The outer calls at 0x1ac918e and 0x1f7eb28 reach the MessagePack and
JSON dispatchers respectively. The array tuple reader calls 0x1aec430 at
0x1afae12. The two JSON paths converge on 0x1ec1710 at 0x1dba7e1 and
0x1de66a3. Their field strings at 0x5c87bc and 0x5d1e6c end in
`always_close_on_withdraw`, `s` and `struct Vault with 13 elements`.
Pair cleanup at 0x2782480 tests capacities at +56 and +80 and a nested
map at +104, consistent with two strings and the user state map.
The tuple name and field interpretation are inferences. The byte path
guards count overflow at serde_core/src/de/value.rs 1096:17. Dispatch
through this path does not establish that a byte decodes as a tuple.

## Implementation and comparison

[src/lib.rs](src/lib.rs) instantiates the independently authored
[SmallMap](../RE-001-node115-foundation-smallmap-content-wave5/small_map/src/de.rs)
with the [vault record](../RE-008-alt-vault-oracle-meta/harness/l/src/trackers.rs)
and a local User(Address) newtype. The initial probe imported User from
alt_state_decode. Its three sequence readers qualified. The 720-byte object
reader had 499 raw equal bytes and 495/640 equal outside relocations.
The generated key copies differed after the call to 0x285f6c0. The verifier replays [negative.bin](negative.bin). See
[negative.json](negative.json) for the failed comparison, hashes and fields.
Defining the wrapper in the probe changes code generation and closes that
gap and preserves all three sequence body hashes. This does not identify the original crate boundary.

[census.json](census.json) records the exact operands, comparison offsets,
CFI and LSDA. [bodies.bin](bodies.bin) contains unmodified compiled bodies.
Zero of four are raw-equal, four qualify, zero are unmatched. 3,048/3,348
bytes agree raw and 3,040/3,040 agree outside 77 four-byte PC32, PLT32 or
GOTPCREL fields with addend -4. Each destination is checked. The external
memcpy slot 0x64df508 is GLOB_DAT. The unwind PLT stub at 0x63f0a50 uses
JUMP_SLOT 0x64ee178. All 312 LSDA bytes agree. FDE instruction streams agree
with no extra trailing DW_CFA_nop bytes on these four records. The
comparison rejects an opcode change and a redirected memcpy, even though
the latter passes a mask-only check. Truncation fails the length checks.
The already registered nested readers 0x27e1080 and 0x27f8400 are excluded.

## Reproduce

Run from repository root on Linux x86-64 with binutils, Python, pyelftools,
rustc and cargo 1.95.0. [check.sh](check.sh) pins the locked offline builds,
target and flags. Cargo.toml selects 16 codegen units, opt-level 3, ThinLTO
and overflow checks. Only object files and static target bytes are read.
See [offline.log](offline.log) for both fresh build results.

```sh
p=research/work-items/RE-001-node115-vault-map-27db300
bash "$p/check.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
readelf -Wr artifacts/node/115/hl-node | grep -E '064df508|064ee178'
for a in 2da9330 2782480 27db300 2807fa0; do
  objdump -d -M intel --start-address=0x$a --stop-address=$((0x$a+240)) artifacts/node/115/hl-node
done
```

To reproduce the earlier negative probe, replace the local User declaration
and Address import with `use alt_state_decode::{trackers::Vault, User};`
in a scratch copy at the same depth. Use the build command in check.sh.
Compare the JSON visit_map STT_FUNC to 0x27cd4f0 with census.rows_for and
byte_progress.compare. Regenerate the final packet with
`python3 "$p/compare.py" DEPS --write` using the final release/deps directory.
Register via the census command above with --register in place of --verify,
then run make catalogue and python3 tools/byte_window_overlaps.py.

No gate change. Original types, full field semantics, helper implementations,
dynamic bindings, CIE/personality, vtables and whole-ELF identity remain
open. Next compare the two JSON value entry points against the shared
13-field visitor.
