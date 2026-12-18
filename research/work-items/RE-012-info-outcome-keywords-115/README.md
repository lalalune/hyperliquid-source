# RE-012 #3921 · How are outcomeTemplates keywords written?

Info API on Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout 5c8f6049e6. Linked ELF virtual addresses, exclusive ends.
Only static comparisons. Neither the captured node nor the generated code ran.

## Evidence

The response encodes keywords as an array of two-element arrays. The
[projection](../RE-012-info-outcome-projection-115/) places keywords at
offset 72. Its wire trace is replayed here. Response tag 54 leads through
0x2ef49f0 and 0x2eb5000 to 0x2ee2640. The row writer passes the field at
0x2ee2727 through 0x2ee4390 to 0x2ebc750. The call at 0x2ebc8b2
reaches **0x2eb6a40**. The nested call at 0x2eb6e66 writes the hint at 0x2ee2ce0. The checked jump
table at 0x642320 selects dateTime, date, string, shortString, hlPerp,
uInt and uDecimal in order.

Offsets here are relative to 0x2eb6a40. Tag 2 selects two ring slices.
The lengths use shifts by five. The first value is 24 bytes after its
string key and the next pair is 32 bytes ahead. The tree alternatives
use value base +0x114 plus index at +0x370 and +0x66c. The opening
bracket at +0x5e precedes the zero-length branch to +0xba and the
early closing bracket at +0xd0. For a nonempty sequence the first pair
opens at +0x3ad, escapes the key at +0x3d6 and separates it from the
hint at +0x409. The following pairs take the comma path at +0x6a0 and
rejoin at +0x420. A nonzero result at +0x42b returns without closing
the pair. On success the inner bracket closes at +0x450. Exhaustion
reaches the outer close at +0x865. The writes target the in-memory
byte vector. No transport or persistent writes are established.

## Implementation and comparison

[ser.rs](ser.rs) uses the MIT hybrid iterator model and inferred type
names. It invokes serde_core 1.0.229 collect_seq with serde_json 1.0.154.
The display-number entry gives the escape routine another caller. No
claim is made about that entry or the probe's map adapter. The existing
locked dependency build supplies the libraries. The rlib uses 16 codegen
units and the ThinLTO static library uses four, with opt-level 3 and
overflow checks enabled.

The sole new window is the shared dependency at **0x2eb6a40..0x2eb7600**.
The complete symbol and FDE cover 710 instructions. Of 3,008 bytes,
2,925 agree raw and all 3,008 agree after relocation. It is the only
single-start FDE of this length. The compiler has 17 PLT32 fields for
escape, hint and reserve calls, four PC32 fields for btree/navigate.rs
locations at 534:47 and 161:36 and four GOTPCREL fields for unwrap_failed.
Each four-byte field must start at zero. Placement uses the checked
destination or slot minus four minus field VA. Destinations are target
informed. Only the FDE scan masks these fields. Moving each destination
by one separately or changing the first opcode fails. Removing the
iterator size hint produces 2,196 bytes and receives no credit. An
exploratory upper-bound-only build still matched. The original lower
bound cannot be inferred from this comparison.

[census.json](census.json) preserves raw and placed bytes, symbol edges,
the negative build, jump-table offsets, literals, escape tables, relative
slots, CFI and LSDA sites. [bodies.bin](bodies.bin) contains only the
unplaced sequence writer. The hint, escape, reserve and grow helpers at
0x2ee2ce0, 0x2ecabd0, 0x2ef3770 and 0x2ef3680 also agree after placement
without new credit. CFI matches exactly except for four extra trailing
zero bytes on the rebuilt reserve. LSDA site bytes agree. Linked unwind
pointers, the full caller, the external allocator and panic bodies, and
whole-component ownership remain open. No first-party credit or gate
change. Next compare the 96-byte pair sequence at 0x2eb9be0.

## Reproduce

Run at the repository root with cached dependencies and fresh output
directories. [offline.log](offline.log) records versions, object manifest
hashes and both replays. The pinned allocator emitted two cfg warnings.

```sh
set -eu
p=research/work-items/RE-012-info-outcome-keywords-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
rustfmt +1.95.0 --check --edition 2021 "$p/ser.rs"
for d in work/i33C work/i33D; do
    bash "$p/build.sh" "$d"
    (cd "$d" && sha256sum -c keywords.sha256)
    python3 -B "$p/census.py" "$d"
done
diff work/i33C/keywords.sha256 work/i33D/keywords.sha256
```
