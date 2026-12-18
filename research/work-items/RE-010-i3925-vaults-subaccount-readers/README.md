# RE-010 #3925 | SubAccount MessagePack reader and visitors

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline 736d4b107d. Can all nine previously masked functions be
placed at once, including calls between them and the exceptional exits?
Static only. Update the existing vaults intervals in fp-foundation and
keep each original comparison under prior_candidate.

## Reproduce

Use Linux x86-64, Python 3.12, Capstone 5, pyelftools 0.33, GNU
c++filt and rustc 1.95.0 (59807616e). Run from the repository root.
Use fresh directories as the upstream script replaces build and objects.

```sh
set -eu
p=research/work-items/RE-010-i3925-vaults-subaccount-readers
r=research/work-items/RE-002-node115-elf-rmp-action-readers
for s in "$p" "$r"; do (cd "$s" && sha256sum -c MANIFEST.sha256); done
for d in work/v29sub-a work/v29sub-b; do
    CARGO_BUILD_JOBS=4 bash "$r/build.sh" "$d"
done
python3 -B "$r/replay.py" work/v29sub-a work/v29sub-b
python3 "$p/check.py" work/v29sub-a work/v29sub-b > work/v29-sub.log
cmp "$p/offline.log" work/v29-sub.log
python3 -m pytest -q tests/test_elf_rmp_action_readers_115.py
```

Both offline builds contain the prior packet's models. The binaries are
unlinked. The checker uses --write to emit records.json and placed.bin
and --register to update the registry before make catalogue. It reuses
the JSON reader packet's ELF and frame routines. No captured code runs.

## Results

All intervals below are whole STT_FUNCs and .text FDEs. Each model has
three masked copies and one hit per placed body. The internal calls at
the listed sites are checked after placement. Each external call is
decoded from the containing FDE start recorded in records.json.

| Function and extent | Call sites | Before | Placed |
|---|---|---:|---:|
| visit_seq 0x180b900..0x180bbe6 | 0x1aff811 | 671 | 742 |
| visit_bytes 0x180f510..0x180f621 | 0x1afef1e 0x1aff048 | 269 | 273 |
| any_inner 0x1afe870..0x1b0075b | 0x26842cb | 7509 | 7915 |
| visit_seq 0x2f906b0..0x2f90996 | 0x307d8b1 | 668 | 742 |
| visit_bytes 0x2f94620..0x2f94731 | 0x307cfbe 0x307d0e8 | 269 | 273 |
| any_inner 0x307c910..0x307e7fb | 0x38acc6b | 7506 | 7915 |
| visit_seq 0x47e30d0..0x47e33b6 | 0x4c07d11 | 668 | 742 |
| visit_bytes 0x47e6e30..0x47e6f41 | 0x4c0741e 0x4c07548 | 270 | 273 |
| any_inner 0x4c06d70..0x4c08c5b | 0x58c84bb | 7507 | 7915 |

Full CIE and FDE matches after placing the CIE distance, PC, and where
present the personality and LSDA references. The unmodified exception
tables match for visit_seq (36 bytes) and any_inner (164 bytes).
visit_bytes has a 24-byte CIE, 20-byte FDE and no LSDA. No repeated
credit for shared metadata, original bodies or helper matches.

## Placement and controls

After examining the target, withhold all nine bodies. The hypotheses
below are specific to this image. Keep prior model assignments and
addresses and solve the 378 object fields before comparison. Mask only
four-byte PC32, PLT32 and GOTPCREL operands. Fill each original zero
field with S - P - 4. Keep choices and witness addresses in records.json.

* 291 destinations come from other readers with the same modeled field
  role or data. Partition at 0x2a00000 and 0x46f0000 and use any_inner
  bodies of at least 4000 bytes. For U8Deserializer and the value.rs
  1096:17 location include smaller peers as well.
* 21 visitor references and nine internal calls follow address rank among
  the three matches for the compiled role. Six GOT slots follow unique
  relative relocations to the corresponding any_num helper.
* Three StringVisitor calls use the independently decoded call at +109
  in 0x18782c0, 0x2fff3a0 and 0x484ca30. See the bridge-string-helper
  packet RE-001-i11389-r6w30 for the shared string path.
* Match every entry of 18 signed relative tables including shared
  suffixes. Take the first matching descriptor above the local Expected
  table for &str for 18 operands. For three references to the alias
  sub_account_user reject the occurrence preceded by an opening
  parenthesis inside assertion text.
* Six drop calls use the two known result drop records in the first
  and last area. The middle region lacks this exact match. The 82-byte
  model 102 loads a value at +16. The candidate instead adds 16 to the
  pointer (instruction at +37, bytes +38 and +39 differ outside the
  object's relocation fields). Search full middle-region FDEs for that
  one change, decoded as add rdi, 0x10. Use the lowest of three matches
  for the three remaining calls. 0x3001b10 gives exact reader bytes.
  Substituting 0x3002620 or 0x3007090 at each site passes the masked
  comparison and fails the raw one. The rank choice is an inference.
  The typed model misses the helper at those two bytes. All three
  candidates match the same masked tuple-payload drop object in
  RE-002-node115-hashbrown-rmp-collections. Replay checks its pinned
  bytes and relocations separately. No additional helper registration.

Also reject extent shifts in both directions and a one-bit error at
each displacement. The result is 25,337 to 26,790 equal bytes (+1,453)
across nine existing intervals. The name, sub_account_user and master
aliases follow the prior probe. No claim about the complete account
model, helper bodies, global linker order or full component identity.
