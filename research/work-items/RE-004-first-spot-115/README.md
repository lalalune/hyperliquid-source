# RE-004 #3908 · Which spot registrations can append a pair at 0x3c484f0?

- Component `assets`, Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference `8b06986451`. One relocation-qualified registration window. Helpers below are supporting evidence only. No component gate change.

## Reproduce

Run from the repository root on x86-64 Linux with rustc 1.95.0, Capstone 5.0.7 and pyelftools 0.33. Only independent Rust controls run. The captured ELF is read as data.

```sh
p=research/work-items/RE-004-first-spot-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/replay.sh"
objdump -d -Mintel --start-address=0x3c484f0 --stop-address=0x3c487fa artifacts/node/115/hl-node
```

`replay.sh --generate` writes the compared object body and census. `python3 -B "$p/census.py"` registers only this window through the shard upsert. Build flags, input hashes and tool versions are in the script and `offline.log`. No Cargo dependencies. The projection uses the repository's `src/node115-base/src/l1_map.rs`.

## Evidence

The complete .text FDE covers [0x3c484f0, 0x3c487fa), linked FDE 0xe54098, CIE 0xca6ed8. No LSDA. Three calls through RELATIVE slot 0x64e7cf0 at 0x2c53b11, 0x55c4f48 and 0x55c57b8 put a return buffer in RDI, metadata in RSI and pointers to twelve input bytes and two indices in RDX and RCX. The latter two sites occur in separate callers with the same length. The callers read the result word after the call. The panic location at 0x64768f0 resolves to `l1/src/spot_meta.rs` line 125 column 37.

1. At +0xe the spot count at metadata+16 must be <= 99998. Equal indices fail next, then base zero. All six rejected cases use tag 238 with a static slice. The verifier checks both copies of each string and places every LEA.
2. The quote must have a false byte in the map at metadata+0x2e8. Absence fails. The small representation calls 0x4556d70, the large representation walks a tree. This precedes the base lookup at 0x3c4869b. An absent base reaches unwrap through 0x64df830.
3. If empty, base must be 1 with exactly four name bytes `PURR`. Otherwise the loop at 0x3c486d0 compares both orientations of each 32-byte record. It compares against base first in both orientations.
4. At 0x3c48704 the input pair and twelve additional bytes are copied for append. The previous length becomes the result at +8 and is appended only to the base token's list at offset 80 in its 344-byte row. Success tag 418 is stored at 0x3c4878c.

The twelve bytes are modeled as three words. Their exact type and significance, the four trailing record bytes, the name's original container, and the unused error variants are unresolved. The harness uses a String and a 112-byte result projection. The `check` and `reserve` users model sharing of collection code and have no target attribution.

## Implementation and comparison

Two independent builds per configuration must agree on bodies, symbols, relocation records and frames. `census.json` retains raw target and object data, including rejected alternatives. Only object relocation fields of width four are placed. Each target instruction operand, symbol role, relocation type and addend is checked. CIEs match. CFI after FDE header placement matches with four extra zero padding bytes on the registration and search object records. Growth records match from the range field onward.

| VA | Build | Raw | Placed | Same masked body count |
|---|---|---:|---:|---:|
| 0x3c484f0 | LLVM new GVN | 735/778 | 778/778 | 1 of 36 equal-size text FDEs |
| 0x43bbe20 | LLVM new GVN | 94/100 | 100/100 | 10 |
| 0x43bbcd0 | LLVM new GVN | 94/100 | 100/100 | 7 |
| 0x4556d70 | stock | 289/289 | 289/289 | 11 |

All 734 non-relocation bytes in registration match. Stock registration is 784 bytes and retains the earlier length across the search. New GVN emits a 285-byte search instead of 289. The search comparison uses the stock build of the same symbol. No claim that one configuration closes both. The growth calls through 0x64e60c0 and 0x64e6100 bind separate symbol bodies with element widths 32 and 8. Both call 0x43bd550 and use error slot 0x64df498. Those deeper callees, unwrap implementation, original build settings, panic Location object identity, final linking and whole ELF equivalence remain open. No helper or twin is registered.

## Results and limitations

All 1,267 individual byte mutations and 15 one-byte placement shifts fail. Six focused Rust tests exercise error precedence, failed-call non-mutation, tree and wrapped deque lookups, exact name, both orientations, growth, last allowed index, cap rejection and missing-base panic. Three existing map tests also run. These controls complement the static comparison. This covers only the one specified registration extent.


## Review fix, 2026-12-23 (assets lead)

Node 115 loads the panic Location `l1/src/spot_meta.rs:125:37` in 0x3c484f0; the harness had that code in `register.rs`.
It is now `spot_meta::token_mut` in `l1/src/spot_meta.rs` (a `[path]` module, placed on that line and column) and
`replay.sh` passes `--remap-path-prefix PACKET/=` so rustc writes the file name as node 115 does.
The replay passes without --write: bodies.bin and census.json are unchanged. offline.log differs in the register.rs digest and in the digest of src/node115-base/src/l1_map.rs, which main changed after this packet landed (the replay still passes with it).
After the change `tools/panic_locations_115.py` reports 0 first-party Locations without harness code.
