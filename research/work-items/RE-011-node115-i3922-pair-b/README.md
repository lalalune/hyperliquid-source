# RE-011 / #3922 · Data and cleanup tables for two RPC error builders

Component `evm-rpc`, Linux x86-64 node #115 only. The input is
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Validated source and registry base `ad09a43daae7968257e53642b9a83bf38569deaf`.
The shared checkout advanced from `c46f43fc0e5afb0a7209083e0039c82aabd73194`
during initial inspection. Local `origin/main` at
`9c8238245076173cb64643b9d5e19dc931df79d1` and the validation base report
165 first-party windows and 195,259 bytes. No live queries or submission.

## Evidence

- Change types: non-ui
- Proof of change: [Wave 2](../RE-011-i3922-evm-rpc-relocations-wave2-115/comparison.json) leaves 23 fields across these two registered bodies. The [unwind ledger](../RE-002-node115-unwind-comparison/open.tsv) lists both under `not-built`. The earlier [API](../RE-011-i3922-api-error-message/README.md) and [forwarding](../RE-011-i3922-forward-error-message/README.md) packets identify literals and code paths. This comparison recovers the actual compiled data sections, table relocations and exception metadata.
- Test results: Two clean builds produced identical objects. Both checks returned identical [raw records](records.json) and rejected seven mutations.
- Runtime logs: [Offline checks and target disassembly](offline.log). No captured or rebuilt program ran.

## Observations

All addresses are original ELF VAs. Ends are exclusive. The verifier requires each
registered target hash, whole Rust symbol, FDE extent, original unplaced body
and relocation list to agree. It uses the current Wave 2 candidates for the
before/after comparison. Each independently placed PC32 field uses four bytes.

| Consumer | Raw matching bytes before | After | Residual fields before → after | FDE | LSDA |
|---|---:|---:|---:|---|---|
| 0x174c7b0..0x174c927 | 351/375 | 363/375 | 6 → 3 | 0x107e890 | 0x19cae4 |
| 0x174c930..0x174cbbd | 586/653 | 605/653 | 17 → 12 | 0x107e8d8 | 0x19cb00 |

Eight of 11 compiled references to `.rodata` have unique placements across
the target section. The search uses entire input sections or the ELF symbol
size for merged strings, including template terminators. For each unique hit
S, the predicted displacement at field P is S − 4 − P. The captured LEA
then verifies the destination. The two consumers share the same 28-byte
format template at 0x449bd4.

| Object VA | Bytes | Evidence | Placements |
|---|---:|---|---:|
| 0x480c99 | 29 | Invalid transaction response. | 1 |
| 0x480c7e | 27 | Unable to send transaction. | 1 |
| 0x449bd4 | 28 | Unexpected error format | 1 |
| 0x480500 | 16 | Four signed dispatch offsets | 1 |
| 0x48089c | 18 | Missing request IP | 1 |
| 0x4401e1 | 14 | API error format | 1 |
| 0x480cd4 | 12 | u32 values 40001, 40003, 40004 | 1 |
| 0x4808ae | 12 | rate limited | 4 |
| 0x4807c2 | 55 | Display failure diagnostic | 40 |
| 0x43b857 | 2 | c0 00 | 986 |

Of 213 distinct bytes, 197 are raw equal and 16 match after applying four
real table relocations. Only the last two-byte object overlaps the data
registry. The seven uniquely placed objects span 144 bytes. Repeated bytes
match at the observed references and give no independent placement credit.

At 0x174c952 the API builder loads the dispatch base. The next instructions
sign-extend, add that base and jump. For cell offset j and object addend A,
the target is 0x174c930 + A − j. Testing all 4-byte aligned bases against
all four entries yields 0x480500 independently of the LEA operand. Entries
0 and 2 share 0x174c962, entry 1 selects 0x174c9a1 and entry 3 selects
0x174c9ab. The latter can select the code table via the LEA at 0x174cae4
and the scaled load with bias −8 at 0x174caeb. These bindings explain
the sharing of display and numeric paths. Their original Rust type names
and the reachability of every literal remain uncertain.

## Exception records

Both compiler LSDA sections are raw equal, 56/56 bytes including three
trailing zero bytes in the forwarding section. The logical lengths are
25 and 28. All eight call-site ranges and four nonzero landing pads align
with decoded instruction boundaries. Forwarding reserve and lazy-init calls
at 0x174c809 and 0x174c8ee select 0x174c906 and 0x174c8f6. In the API
builder the four calls in [0x174c9f3, 0x174ca9e) share 0x174cb9b,
while the call at 0x174cb83 selects 0x174cb8b. Actions are zero.

The frame comparison resolves the CIE back-reference, initial PC and
LSDA pointer by their referents. It compares CIE contents with the
personality pointer normalized and checks the symbol via the project's
`rust_eh_personality` map. CIE 0x103d604 uses RELATIVE slot 0x64efa28
with addend 0x5cad7b0. The forward frame agrees under these rules.
The API object FDE is 80 bytes against 76 in #115. Removing four
verified trailing DW_CFA_nop bytes gives the same call-frame program.
The raw frame records retain all address fields, lengths and padding.

## Reproduce

Run at repository root using the versions in [offline.log](offline.log).
[build.sh](build.sh) checks source hashes, takes the API harness's two
Rust sources and substitutes only the allocator declaration with the
[existing sized allocation boundary](../RE-011-i3922-box-factories/probe.rs).
It calls rustc directly with one codegen unit, edition 2021, optimization,
overflow checks and ThinLTO on the consumer. The no-op linker preserves
post-LTO objects with unresolved imports. This bypasses Cargo and its
native allocator build. No lockfile or linked allocator equivalence is claimed.
A preliminary default-allocator build gave 368 and 646 bytes and different
LSDA bytes. Those mismatching bodies were excluded.

```sh
set -eu
D=research/work-items/RE-011-node115-i3922-pair-b
W=work/i3922-pair-b
mkdir -p "$W"
(cd "$D" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
a=$(bash "$D/build.sh")
b=$(bash "$D/build.sh")
cmp "$a" "$b"
python3 -B "$D/verify.py" "$a" > "$W/check-a.json"
python3 -B "$D/verify.py" "$b" > "$W/check-b.json"
cmp "$W/check-a.json" "$W/check-b.json"
cmp "$W/check-a.json" "$D/records.json"
```

In [records.json](records.json), xrefs give LEA VA, raw bytes, field offset,
destination and uniqueness. Cells give byte offset, addend and destination.
Sites give start, end, pad and call VAs. Rejections give object file offset,
old byte, new byte and failure reason. Controls change a message symbol,
template terminator, dispatch addend to a different valid arm, numeric code,
consumer opcode, landing pad and CFA operand.

## Limits

Two normalized-only windows, zero raw-equal and zero unmatched. The remaining
15 four-byte fields are listed per body. All 968 other bytes match. No
registry or gate changes. Data placement depends on the known code VAs and
the captured read-only section. Helpers, the complete linked layout, error
payload types and runtime behavior remain open. A next check is to compare
the compiled method slots behind 0x6411220, shared by both lazy-init paths.
