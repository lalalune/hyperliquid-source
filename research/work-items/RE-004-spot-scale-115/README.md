# RE-004 #3908 — How are two owned records scaled at 0x50ea210?

Assets, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Independent Rust model based on static observations. Reference checkout
`6936bac3e8c8641b92190de467a0134a68a74a35` includes the sibling
RE-004-spot-record-115 cleanup comparison and RE-004-spot-product-115 reader.
RE-001-node115-loc-edge-50ea51c previously identified the first bounds edge.
One first-party FDE is relocation-qualified. No gate requested.

## Reproduce

From the repository root with the authenticated node and locked crates available locally:

```sh
p=research/work-items/RE-004-spot-scale-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/replay.sh"
objdump -d -Mintel --start-address=0x50ea210 --stop-address=0x50ea567 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x51fa8cb --stop-address=0x51fa8e3 artifacts/node/115/hl-node
```

The script builds the locked b19 harness offline for its tikv-jemallocator
dependency. It builds scale.rs twice with rustc 1.95.0, ThinLTO, opt-level 3,
four CGUs, overflow checks and LLVM inline threshold 275. These are
reproduction settings. The original build graph and flags are unknown.
Only the model tests execute. offline.log contains stdout with versions,
hashes and counts. Cargo also warns about two vendor target_arch cfg values.
Transient objects stay under work/. Pass --write only to regenerate the
unplaced Rust object text in bodies.bin and the comparison in records.json.

## Observations

All addresses are ELF VAs. FDE 0x131c220 covers [0x50ea210,0x50ea567).
Caller 0x51fa7a0 sets RDI to rsp+0x708, RDX to rsp+0x40, RSI to RBX
and RCX to R12 before the direct call at 0x51fa8de. This is a checked
xref, without a claim of exhaustive caller coverage.

* The input stride is 296. Qword tests at 0x50ea239 and 0x50ea35e
  select exactly tag 1. All other tags leave the amount at positive zero
  and skip both lookups. Each selected side loads the index through R8.
  The pair vector at metadata +8/+16 uses stride 32 and its first word
  indexes the second vector at +32/+40. The latter stride is 344.
* At 0x50ea270 and 0x50ea399 an unsigned byte at token +73 selects
  one of 256 doubles. The conversion of input +8 uses the pool at 0x451210
  and subtraction at 0x450170 followed by horizontal addition. DIVSD at
  0x50ea29c and 0x50ea3c8 divides the unsigned conversion by the table
  entry at 0x7cab68 + 8*d. All 2,080 pool bytes agree with the object.
  Iterating binary64 multiplication by ten reproduces every entry.
  Parsing 1eN separately differs for 195 entries.
* Each 72-byte result copies input offsets 24..40, 248..256, 256..276
  and 276..293 to +0, +24, +32 and +52. The amount goes to +16.
  These ranges are half-open. Three trailing bytes have no assigned value.
  The model's pair, id, address, key and Cell names are layout hypotheses.
  Reloads make Cell useful for the model but do not identify the source type.
* Four normal-path indirect frees use slot 0x64df4a0, resolving to
  0x635de30. The capacity words at +192 and +96 skip zero and the
  high-bit-only niche. The latter buffer also skips tag 2 at +56.
  Deallocation sizes use capacity times 32.
* Bad pair indices use slot 0x64df620 and bad token indices use 0x64df830.
  RELATIVE addends are 0x1680cbf and 0x1680c10. Location records at
  0x6492f08 and 0x64768d8 resolve to l1/src/spot_meta.rs (590,25)
  and (119,33), respectively. The model's source path and coordinates
  differ. Their actual values are recorded alongside the placements.
* LSDA 0x38d220 directs first-side failures to 0x50ea545, dropping
  both records. Second-side failures enter 0x50ea540 and drop only the
  second. The calls at 0x50ea54b and 0x50ea55a share 0x50eed70.
  The tail calls _Unwind_Resume via PLT 0x63f0a50 and JUMP_SLOT 0x64ee178.

## Comparison and controls

Returning the two rows directly gave 717/855 raw equal with residual
stores at +0x292 through +0x2cc. Staging both byte-array tails before
assigning numeric fields yields 775/855 raw equal. The only 84 masked
bytes are 21 four-byte ELF relocations (PC32, GOTPCREL or PLT32).
records.json lists the fields and destinations in parallel order.
Using S + A - P with those addresses reproduces all 855 bytes.
The CIE agrees after accounting for the personality reference to
0x5cad7b0 through 0x64efa28. CFI agrees except four extra object
DW_CFA_nop bytes. The complete 36-byte object LSDA matches.

The local Rust drop matches the 95-byte FDE at 0x50eed70 (87 raw,
two GOTPCREL fields, equal CFI, no LSDA). This twin of 0x46e9fc0
receives no new registration. Across both functions all 950 one-bit
mutations, one per byte, fail at least one of the relocation-qualified
and placed comparisons. Both shifted bases fail. Six model tests cover
layout, distinct rows, unsigned rounding, extreme scales, skipped indices
and each lookup at its length.

The resolved helper addresses do not prove linked identity of the
allocator, panic runtime or external unwinder. No vtable operand occurs
here. The private types, source locations, surrounding caller, complete
ELF and assets denominator remain open. Next trace the index stored at
caller rsp+0x40 and downstream uses of the two output rows.


## Review fix, 2026-12-23 (assets lead)

Node 115 loads the panic Location `l1/src/spot_meta.rs:590:25` in 0x50ea210; the harness had that code in `scale.rs`.
It is now `Meta::pair and Meta::token` in `l1/src/spot_meta.rs` (a `[path]` module, placed on that line and column) and
`replay.sh` passes `--remap-path-prefix PACKET/=` so rustc writes the file name as node 115 does.
The token lookup unwrap that #115 reports at l1/src/spot_meta.rs:119:33 moved there too (Meta::token). verify.py now expects the Location path l1/src/spot_meta.rs and records target_location_equal true for both (it compares with the #115 values 119:33 and 590:25 that tools/panic_locations_115.py reads from the target). replay.sh also remaps the local rust-src to /rustc/COMMIT. bodies.bin is unchanged; records.json changed only in these two Location records.
After the change `tools/panic_locations_115.py` reports 0 first-party Locations without harness code.
