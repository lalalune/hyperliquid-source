# RE-012 #3921 · Which headers survive conversion of a raw reply?

Info API, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base abf7fee8e0. All addresses are linked ELF virtual addresses. Ranges
exclude the end address. Only static parsing and offline builds were used.

## Evidence

The [reply converter](../RE-015-i3921-info-api-reply-conversion-115/)
identified the raw arm of 0x2b92590. At 0x2b925e1 its indirect call
through 0x64e77e0 resolves by R_X86_64_RELATIVE to 0x2ed92e0.
The [earlier byte scan](../RE-001-i3929-w14n42-ascii-copy/) identified
the tab and printable ASCII predicate. [census.py](census.py) joins both
ends of that path with calls and data from a single compiled Rust probe.

At 0x2ed9302 the converter passes the header map and the 12 bytes at
0x641e34 (`content-type`) to 0x2ef4190. That routine calls the http
0.2.12 specialization of HdrName::from_bytes at 0x2f04a70. A failed
lookup or rejected byte returns the absent String sentinel. Tab and
bytes 0x20 through 0x7e pass. Empty input returns a present empty
string, so it **does not** select the default. On absence the converter
allocates 16 bytes and copies `application/json` from 0x453040.

The converter reads status at +128 and the 32-byte body at +96.
At 0x2ed9394 it hands 0x2ef3930 a tuple containing that status, one
header pair and the body. The 32-byte constant at 0x458860 agrees
with the rebuilt CONTENT_TYPE representation. Other input headers
are discarded. Both the normal and unwind paths call the map destructor
at 0x2ed9590. On unwind before the handoff, the flag in bpl also enables
the Bytes release call through +32 of its dispatch table. The concrete
dynamic table and the final response construction remain unverified.

## Implementation and comparison

[rows.rs](rows.rs) uses the existing MIT batch 10 Raw and response types
and the pinned http and bytes crates. The exported accessor preserves
the header function's general Rust calling convention in this small
probe. It has no assigned target. A direct wrapper with no pointer
escape yielded 252 bytes for the lookup. Eagerly destructuring the
input with an external sink gave 397 bytes for the converter.

| Full FDE | Raw equal | Fields | Placed equal | Same-size matches |
|---|---:|---:|---:|---:|
| 0x2ed92e0..0x2ed93f5 | 235/277 | 12 | 277/277 | 1/148 |
| 0x2ef4190..0x2ef428f | 228/255 | 7 | 255/255 | 1/144 |
| 0x2f04a70..0x2f04df7 | 875/903 | 7 | 903/903 | 4/64 |
| 0x2ed9590..0x2ed96ce | 279/318 | 10 | 318/318 | 28/97 |

Only the converter is proposed for first-party registration. The
general header helper remains uncredited pending ownership review
of the earlier residual. The two shared dependencies already have
windows. Their direct edges disambiguate identical candidates.

[bodies.bin](bodies.bin) is the unlinked converter. [census.json](census.json)
retains complete raw and placed comparisons, FDEs, slot checks, source
hashes and the negative downstream build. The scan excludes four bytes
per actual PC32, PLT32 or GOTPCREL field across single-start FDEs.
Placement uses the observed symbol or slot VA plus the object addend
minus field VA. The second half of CONTENT_TYPE uses +12, all others
use -4. Each destination shifted by one and each first-opcode flip
fails. A rebuilt `application/jsom` control gives identical converter
instructions and fails the separate data comparison. Both panic locations
agree in source suffix, line and column. Build path prefixes and lengths
differ. LSDA site bytes agree. The converter object has four extra
trailing zero CFI bytes. The other three CFI records match.

The probe for 0x2ef3930 yields 2,169 versus 1,487 bytes. Its error
policy is an assumption. Nested hash, parse, allocation and cleanup
helpers, runtime behavior and linked unwind identity remain open.
Next trace 0x64dfd48 in that tuple converter. No gate change.

## Reproduce

Run at the repository root with fresh work directories. The locked
batch 10 build permits the implicit autoref lint in its vendored http
crate. No dependency source was edited. Rust 1.95.0 uses opt-level 3,
checked overflow, 16 rlib and five ThinLTO staticlib codegen units.
[offline.log](offline.log) records versions and the two replays.

```sh
set -eu
p=research/work-items/RE-012-info-raw-content-type-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
rustfmt +1.95.0 --check --edition 2021 "$p/rows.rs"
for d in work/i30C work/i30D; do
    bash "$p/build.sh" "$d"
    (cd "$d" && sha256sum -c rows.sha256)
    python3 -B "$p/census.py" "$d"
done
diff work/i30C/rows.sha256 work/i30D/rows.sha256
python3 -B -m unittest tests.test_info_api_reply_conversion_115
```
