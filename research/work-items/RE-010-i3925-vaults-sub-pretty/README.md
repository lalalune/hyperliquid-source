# RE-010 #3925 | Place the three SubAccount pretty JSON writers

Vaults, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 9ec901fb6b. Can we resolve all 72 batch 8 relocation operands
from outside the three complete functions? Static only. This supersedes
the masked comparisons without adding any physical interval.

## Reproduce

Linux x86-64, rustc 1.95.0 (59807616e), LLVM 22.1.2, Python 3.12.3,
Capstone 5.0.7 and pyelftools 0.33. Use the first build variant of
RE-010-i3925-vaults-json-state, ThinLTO, opt-level 3 and overflow
checks. Its UserState patch leaves SubAccount unchanged. No binaries run.

```sh
set -eu
p=research/work-items/RE-010-i3925-vaults-sub-pretty
d=research/work-items/RE-010-i3925-vaults-json-state
base=research/work-items/RE-007-node115-vaults-identity-batch-8
for dir in "$p" "$d" "$base"; do (cd "$dir" && sha256sum -c MANIFEST.sha256); done
mkdir -p work/json9/b
cp -r "$base/harness" work/json9/b/
(cd work/json9/b/harness && git apply "../../../../$d/state.patch")
for out in out1 out4; do
  CARGO_HOME=$PWD/work/json9/home CARGO_TARGET_DIR=$PWD/work/json9/$out RUSTFLAGS="-C save-temps -C codegen-units=256" cargo +1.95.0 build --locked --offline -j4 --release --target x86_64-unknown-linux-gnu --manifest-path work/json9/b/harness/Cargo.toml
done
python3 "$p/check.py" work/json9/out{1,4} >work/json9/sub.log
cmp "$p/offline.log" work/json9/sub.log
```

Run from a fresh checkout. Use --write for records and object/placed
binaries, --register for tools/vaults_registry_i3925.py, then make catalogue.
Two builds agree including symbols and frames. Across paths the recorded
comparison ignores local symbol hash suffixes and unplaced source frame
coordinates and FDE. It checks the placed FDE in full.

## Evidence

|ELF VA [start,end)|Collector call|n and s/m witnesses|Vault|Tail|
|---|---|---|---|---|
|0x274bc70..0x274bfb4|0x2573f4f|0x274c270|0x28ba160|0x276c680|
|0x366b500..0x366b844|0x465143f|0x366b850|0x44a6320|0x36c7750|
|0x4d6e0f0..0x4d6e434|0x504fb8f|0x4d6f1c0 and 0x4d96340|0x4d7ea60|0x4d79af0|

Each .text FDE and rebuilt STT_FUNC spans 836 bytes. The same
compiler object matches just these three addresses with its 24
four-byte fields masked. records.json includes xrefs and frame bytes.
The placement hypotheses follow inspection. Erase all three bodies
together. The first two key sets come from adjacent MessagePack
writers. In the third region separate JSON writers reference n and
s/m. The Vault writers select a 322-byte string entry, 520-byte key,
260-byte address helper and 142-byte reserve. Two other 836-byte
writers supply the closing sequence. Their first entry helper is
344 bytes and their keys differ. The third witness is 678 bytes and
has one fewer reserve call, so repeat the Vault reserve binding.
Verify memcpy GLOB_DAT, seven RELATIVE entries and ser.rs Locations
664:42, 2022:9 and 2032:9. Apply S + A - P to the zero object slots
with addend -4. The 24-byte CIE matches and the 80-byte FDE matches
after placing the CIE pointer and PC. No LSDA.

## Result and limits

2240 to 2508 equal bytes (+268). Each placement has one raw hit.
Reject all 2220 non-relocation bit flips, 72 mask shifts, 72 changed
destinations, three shifted starts, three truncations and all s/m
swaps. Four of five direct helper bodies per region agree outside
relocations. The address stand-in is 477 versus 260 bytes. The
actual encoding, remaining helper, indirect, allocator and global
unwind equivalence and whole-component denominator stay open.
No gate change. Next reconstruct the 260-byte address serializer.
