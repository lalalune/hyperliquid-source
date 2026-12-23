# RE-004 · #3908 · Two layouts of the token and address deduction check

Assets, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `c63211e846df7c5288b582334670be70f27ee0ce`. Static analysis and
independent Rust probes only. Which inputs produce a zero deduction, and which
of those cases also sets the second return value?

## Evidence

The [assets inventory](../RE-004-node115-assets-mapped-inventory/inventory.tsv)
lists both as bracketed residuals with location evidence. Both point at
`l1/src/spot_meta.rs` line 119 column 33 via 0x64768d8 on the empty-vector
path. See [first edge](../RE-001-node115-loc-edge-54e1666/README.md) and
[second edge](../RE-001-node115-loc-edge-54e19e6/README.md).
All code coordinates below are ELF VAs, with file offset VA − 0x1000.
[Records](records.json) contain full targets, FDEs, linked operands,
caller excerpts (11 bytes before each E8 through 16 after), and source hashes.

| Half-open .text FDE | RDI group vector | RDI lookup map | Direct calls checked |
|---|---:|---:|---|
| 0x54e1300..0x54e1673 | +0x7c0 | +0x968 | 0x54e1dab, 0x54e9d1b, 0x54e9e04, 0x54eb94c |
| 0x54e1680..0x54e19f3 | +0x1330 | +0x14d8 | 0x54e254c, 0x54e6c1b, 0x54e6d04, 0x54e884c |

These eight sites are checked by decoding their four containing FDEs.
The first site in each row passes R15, R12 and RSP+16, saves RAX at
RSP+48 and copies EDX to R13D. At 0x54e9d1b the caller explicitly masks
the second result to one bit. Indirect callers remain unknown.

### Observed order

The offsets below apply to both starts. A and B denote the 20-byte inputs in
RSI and RDX. The names of the states, maps, addresses and deduction are inferred.

1. At +0x17..+0x56 the helper 0x4200d90 checks B with indices 1, 2, 3,
   returning (0, false) on a hit. The [range evidence](../RE-010-node115-special-addresses/README.md)
   maps them to prefixes 30, 31, 32 hex and exclusive suffix limits
   1,000,000, 1,000,000, 99,999. Comparisons use the entire address.
2. At +0x56 the code copies A and looks it up via 0x4ef4480. It checks the lazy
   fallback even on a hit. Slot 0x64e71a8 resolves to 0x64fd9b0, initially
   state 3, with [initializer](../RE-004-node115-open-order-row/README.md)
   0x3d1e770 clearing byte +0x3e. A nonzero byte +0x3e in the selected
   row skips directly to step 5.
3. At +0x127 it tests B in each group (stride 0x510, map +0x60), then in
   the state map +0x3f0. Empty maps miss, singletons compare all 20 bytes
   at row +0x80 or +0x58. Larger maps hash the original B through 0x4717440
   and pass a copy with the row slice to 0x3ee6740 or 0x3ee69c0. Their
   IMULs at 0x3ee67cb and 0x3ee6a4b use strides 0x98 and 0x70. A hit,
   B equal to the 20 bytes of 0x22 at 0x7c87ef, or a hit for B with family
   0 (prefix 20 hex, suffix below 99,999) returns (0, false).
4. Only now does +0x2f9 require a first token. Zero length at state +0xb8
   takes the unwrap failure via 0x64df830. Otherwise the pointer at +0xb0
   supplies the tag at +0x12c. Tag 1 and equality of A with bytes
   +0x12d..+0x140 inclusive return (0, true), even for a restricted A.
5. At +0xde the same indices 1, 2, 3 are tested on A. A hit returns
   (0, false), otherwise (1,000,000, false). No scaling arithmetic or
   rounding occurs inside either extent.

### Return values in the two immediate callers

The two callers use the first value as a **fixed deduction**. Each saves
it at RSP+0x30, passes it in R9 at 0x54e1e2e / 0x54e25c6 via GOT
0x64e7a10, and tests for result 0x1a2. This slot resolves to
[0x4482740](../RE-004-node115-wave20-fp-l1-census/README.md), which
rejects R8 ≤ R9 and credits R8 − R9. On success the callers divide both
quantities as doubles by 1,000,000 (0x450e80) in the event construction.
The last two calls to 0x54e5c20 / 0x54e5aa0 use −amount for A and
amount minus the deduction for B.

A nonzero deduction clears A's row byte +0x3e at 0x54e2081 / 0x54e27f1
and leads to 0x54ef2c0 / 0x54ef7b0. The second result passes through
R13B to RSP+14. If set, the caller obtains B's row via 0x4e37170 and
sets +0x3e at 0x54e20ba / 0x54e282a. These branches are mutually
exclusive given the three observed return pairs. The checker retains
the operand and write sites in caller_use. This is a bounded static
trace. The complete callers and their error paths are outside the two
compared symbols.

## Reproduce

From the repository root on Linux x86-64 with the tool versions in
[offline.log](offline.log), the vendored schedule-request lock and the
pinned #115 ELF, run

```sh
p=research/work-items/RE-004-token-deduction-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/replay.sh"
```

[gate.rs](gate.rs) reuses the repository's action-dispatch range predicate,
builds the projected maps with hashbrown 0.15.4 and IndexMap 2.10.0, and
keeps the address constant in a separate module. A single codegen unit
produces 891-byte deduction functions. With 16 units, LTO off, opt-level 3 and
overflow checks, the by-value lookup, original-address hash and copied
search key recover both stacks and the shared return tail. No custom
LLVM tail-merging settings are required. Tests cover both layouts, range
endpoints, empty/singleton/multiple rows, precedence, last-byte inequality
and the empty first-token panic. Only reconstructed code runs.

## Shared row access in a second profile

With one codegen unit, the same source also reproduces five supporting
bodies, including both routes to the shared search. The wrapper at
0x4e37170 builds an entry and calls 0x582c250 to select or initialize
the value. Its callers use the returned pointer for the flag writes.
Both the entry and lookup call 0x4ef4560 for the hash, then 0x4eff000
for the bucket. Tests exercise vacant insertion, existing entries and
flag changes across both keys.

| Supporting VA | Raw equal | Placed fields | Same-size masked candidates |
|---|---:|---:|---:|
| 0x4e37170 | 155/164 | 3 | 2 |
| 0x4ef4480 | 202/213 | 4 | 4 |
| 0x4eff000 | 284/316 | 8 | 2 |
| 0x4ef4560 | 359/363 | 1 | 3 |
| 0x4ecead0 | 471/471 | 0 | 16 |

The support records include all candidate addresses, both bodies and
complete relocation and CFI comparisons. No additional windows are
registered. The variable-length hash control prevents specialization
of the writer to 20 bytes. Without it the single-unit hash measured 355
bytes. The shared hash now passes length 20 to the raw-equal SipHash
writer 0x4ecead0. The 16-unit build separately reproduces the default operation
0x582c250 using the row layout adapted from the linked open-order-row
packet. An earlier C-layout projection gave 126/164 raw with 28
differences outside relocations in the vacant-row stores. The field
order now gives 154/164 raw, all three operands placed, a unique masked
match, and four extra trailing DW_CFA_nop bytes in the object. This is
also support only. The one-unit default wrapper remains unmatched.
The insertion at 0x4ef54c0 is still a boundary. The two profiles do not establish a common linked build.

## Comparison and gaps

Both builds produce the same [unlinked bodies](bodies.bin). Per complete
symbol, 809/883 bytes are raw equal, 803/803 outside 20 four-byte ET_REL
operands. Two qualified, zero fully raw, zero unmatched in this pair.
Each matches only its own same-size .text FDE under those masks. The
sources differ in six displacement bytes encoding three state offsets.
No shared-body multiplication. Each field is checked by kind, role,
offset, width, addend and decoded target. Placement uses S+A−P with
the GOT slot for GOTPCREL. The second SPECIAL load uses +12 rather
than −4 to reach byte 16. Capstone 5.0.7 reports size 2 on the MOVD
load at +0x2b7, so the checker reads the trailing signed disp32 at
the decoded ModRM displacement offset and verifies the destination.
Every target byte is toggled individually and every binding shifted
by one in separate rejection controls.

CIE and CFI agree after accounting for the linked CIE pointer and start.
Both source and target have the same trailing DW_CFA_nop bytes.
Neither target has an LSDA. The checker resolves both indirect calls,
the fallback initializer, vtable entries 0x561fc40 and 0x5613900 and the
once.rs and spot_meta.rs locations. The rebuilt unwrap location refers
to the probe. Full vtable, helper and descriptor identity remain open.
All five direct helper extents in the 16-unit build differ from the target
(see helper_extents). In particular the search result is consumed only
as present/absent, and the helper's internal bucket representation is
outside the claim. Opaque fields, full token stride, state ownership
beyond these accesses, final ELF layout and downstream units remain
unresolved. No gate change. Next reconstruct the state transitions around the paired calls at
0x54e20a1 and 0x54e2811.


## Review fix, 2026-12-23 (assets lead)

Node 115 loads the panic Location `l1/src/spot_meta.rs:119:33` in 0x54e1300 and 0x54e1680; the harness had that code in `gate.rs`.
It is now `State::token` in `l1/src/spot_meta.rs` (a `[path]` module, placed on that line and column) and
`replay.sh` passes `--remap-path-prefix PACKET/=` so rustc writes the file name as node 115 does.
The first-token read (tokens.first().unwrap()) is now token(0), the get(0).unwrap() lookup whose Location #115 loads. replay.sh remaps only PACKET/l1 to l1 (the other path modules keep their names) and remaps the local rust-src to /rustc/COMMIT. bodies.bin is unchanged; records.json changed only in symbol hashes and anon constant indices.
After the change `tools/panic_locations_115.py` reports 0 first-party Locations without harness code.
