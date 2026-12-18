# RE-010 #3925 | Vault pretty JSON writers

Vaults, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference f9c2f9dc7a. Can the complete 976-byte Vault writers be
placed from references outside the three matched bodies? Static only.
This replaces the three batch 8 masked comparisons, preserving each
prior candidate. No new physical intervals, dependency credit or gate.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, rustc
1.95.0 (59807616e), LLVM 22.1.2. Run at repository root with a fresh
work/v25pretty. No captured or reconstructed binary execution.

```sh
set -eu
d=research/work-items/RE-010-i3925-vaults-json-state
base=research/work-items/RE-007-node115-vaults-identity-batch-8
for dir in "$d" "$base"; do (cd "$dir" && sha256sum -c MANIFEST.sha256); done
mkdir -p work/v25pretty/b
cp -r "$base/harness" work/v25pretty/b/
(cd work/v25pretty/b/harness && git apply "../../../../$d/state.patch")
for out in out1 out2; do
  CARGO_HOME=$PWD/work/v25pretty/home CARGO_TARGET_DIR=$PWD/work/v25pretty/$out RUSTFLAGS="-C save-temps -C codegen-units=256" cargo +1.95.0 build --locked --offline -j3 --release --target x86_64-unknown-linux-gnu --manifest-path work/v25pretty/b/harness/Cargo.toml
done
p=research/work-items/RE-010-i3925-vaults-vault-pretty
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/check.py" work/v25pretty/out{1,2} >work/v25pretty/replay.log
cmp "$p/offline.log" work/v25pretty/replay.log
```

The MIT batch 8 harness derives Vault with serde 1.0.229 and
serde_json 1.0.154. The state.patch variant adds UserState, leaving
the Vault object digest unchanged. ThinLTO, opt-level 3, overflow
checks, 256 codegen units. Two builds agree on object bytes, symbols,
relocations, helper comparisons and frames. The replay follows the
SubAccount pretty packet. Across paths only symbol hash suffixes and
unplaced source frame coordinates and FDE are ignored. Use --write for
the three outputs and --register for vaults_registry_i3925, followed
by make catalogue.

## Evidence

All addresses are ELF VAs with exclusive ends. The object STT_FUNC and
three .text FDEs are each 976 bytes. A scan masking just the 35 emitted
four-byte relocation fields finds these three copies. Each matches
836/836 outside the fields. Placement writes destination minus operand
VA minus four into each zero field. Each placed body is unique in .text.
The 24-byte CIE matches unchanged. Recompute the CIE displacement and
start PC in each 64-byte FDE and the full record matches. No LSDA.

| FDE | Calling instruction | Raw before | Raw after | Lockup | Commission |
|---|---|---:|---:|---|---|
|0x28ba160..0x28ba530|0x253886d|840|976|0x25b5b60|0x25a16e0|
|0x44a6320..0x44a66f0|0x46340fd|851|976|0x4643ed0|0x4643ed0|
|0x4d7ea60..0x4d7ee30|0x5022aed|855|976|0x5091d50|0x509f0d0|

## Placement hypotheses

The rules follow inspection of this image. The replay erases all three
bodies together before selecting any destination. records.json contains
the reference sets in first occurrence order, per-field operands, ELF
frame bytes, helper comparisons and candidate groups. The regional
witness triples in CASES are MessagePack Vault, pretty SubAccount and
pretty VaultUserState. They give the name and description references,
the start of the eleven-key pool at create_time, the string, key,
address and time calls, end-of-map and the error and reserve sequences.

The user_states reference selects one 55-byte helper per pool.
The relationship and final s references each select one 201-byte helper
with the same key writer. The 186-byte and 291-byte helpers use the
regional key and address or error calls. The commission call is selected
by its 390-byte extent, key, memcpy and error references.

Of the 151-byte wrappers with the same first key call, exactly one
each in the first and third regions calls a 230-byte function with the
same conversion, memcpy and reserve edges as the commission path.
None does in the middle region. The alias hypothesis for that region
predicts that two distinct compiled symbols bind to 0x4643ed0.
Substituting every regional wrapper and the inline candidate yields
one exact placement out of 16, 16 and 17 respectively. This establishes
the shared call destination in the middle copy. It leaves the reason
for sharing and the original Rust types open.

## Controls and gaps

Per copy, 836 single-byte low-bit flips outside the fields, 35 wrong
destinations, truncation, a one-byte shift and swapping description
and create_time are rejected. offline.log records all three replays.
Across 39 direct helper comparisons by source symbol, 26 match outside
their own relocation fields. The time, raw address, user_states and
commission helpers have unequal extents in all three regions. The
middle lockup helper is also unequal (151 vs 390). No new claim on
generic serde helpers, their transitive calls, dynamic providers or
the whole component. Next rebuild the 55-byte user_states helper in this harness
and compare the map traversal it delegates to.

## Follow-up on user_states

The 55-byte helpers are already registered in dep-vendored-crates-06.
On the success path each loads the user_states key and length 11 and
tail-jumps at +20 to a 349-byte FDE. The table below follows this
additional edge beyond the direct-call and RIP reference sets in
records.json. All three destinations are already registered in
foundation-json-entry-variants. Neither group receives vaults credit.

| Wrapper | Tail destination | End exclusive |
|---|---|---|
|0x293aa20|0x25b7700|0x25b785d|
|0x44f43b0|0x46633b0|0x466350d|
|0x4e0aa50|0x5098f70|0x50990cd|

Reproduce the compact disassembly in tails.log with GNU objdump from
the repository root after checking the target digest.

```sh
for x in 0x293aa20 0x44f43b0 0x4e0aa50; do
  objdump -d --start-address=$x --stop-address=$((x+55)) artifacts/node/115/hl-node | grep -E '^[[:space:]]+[0-9a-f]+:' | sed 's/[[:space:]]*$//'
done
```
