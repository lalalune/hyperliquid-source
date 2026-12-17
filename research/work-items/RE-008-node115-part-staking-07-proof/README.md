# RE-008 #3928 · staking · peer jail vote ordering

Linux x86-64 #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base b7afab26968638c5f50e58fd5f8796fe725a398a. Tested
src/node115-staking/src/jailing.rs SHA-256
`664fa8bd2ef0cc6fab510780f5350816ccfeeed8a10c188793f61b840097c8a5`.

## Observations

The RE-008-node115-staking-jailing median evidence starts after vote collection.
At 0x3c3c890 the dispatcher calls 0x3d6f520. It loads the vector pointer
and length, bypasses sorting below two rows, and branches at 21 to the
indirect call at 0x3c3cf52. For 2 through 20 rows it passes prefix length
one to 0x4375f50 at 0x3c3cf23 and rejoins the sum at 0x3c3c8bc.
The insertion helper compares signed dword +0 and unsigned +4 and +8.
On equality it loads +16 and compares against the preceding 24-byte
row's +16. Both first comparison and continued shift use unsigned jae
to stop. The sum at 0x3c3c8cb reads the same +16 field.

## Reconstruction and limits

I interpret these as JailingTime and stake. The live path now sorts
concrete pairs in place, including ascending unsigned stake on ties.
The previous stable time-only sort preserved voter order on ties.
This changes internal row order. Equal dates still return the same median.
The optional public adapter retains its missing-date result. No claim
about invalid packed dates or absent timestamps in live input.

The ten local Cargo dependencies are unchanged. Both real crate callers
have PLT32 calls to the same raw-equal 483-byte helper (128 instructions,
zero masks or relocations in the body). The base median referenced a
387-byte helper. A separate one-codegen-unit trial emitted a 356-byte
helper and failed identity. Only the 16-unit result is claimed.
RE-002-node115-hashbrown-sort-keys-raw already registered this helper
from a generic triple probe. This binds it to the staking implementation,
adding zero unique catalogue bytes. No caller identity, large-sort
identity, whole-node equivalence, runtime or gate claim.

## Offline replay from the root

```sh
make doctor
make verify
p=research/work-items/RE-008-node115-part-staking-07-proof
python3 "$p/verify.py" > work/s07-replay.log
diff -u "$p/offline.log" work/s07-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustfmt +1.95.0 --edition 2024 --check src/node115-staking/src/jailing.rs
cargo +1.95.0 test -j2 --locked --offline --manifest-path src/node115-staking/Cargo.toml --target-dir work/s07/tests
```

Doctor reported analysis ready and exact rebuild unavailable. Import and
packet checks passed on base. See offline.log for the build, FDE checks,
direct jump boundary checks and two in-memory jae to jge corruptions
rejected by body comparison. controls.log includes the base call and
symbol size and 136 passing tests including 2, 20 and 21 rows, signed
dates and weights spanning the sign bit. The 21-row test covers Rust
behavior only. The target was never executed.

To repeat the base comparison with the same local dependency paths
use a fresh work/s07/base directory and the base revision available locally.

```sh
mkdir -p work/s07/base
git archive b7afab26968638c5f50e58fd5f8796fe725a398a:src/node115-staking | tar -x -C work/s07/base
sed -i 's|path = "../node115-|path = "../../../src/node115-|g' work/s07/base/Cargo.toml
cargo +1.95.0 rustc -j2 --offline --locked --manifest-path work/s07/base/Cargo.toml --release --lib --target-dir work/s07/base-out -- -Ccodegen-units=16 -Coverflow-checks=yes --emit=obj
objdump -r work/s07/base-out/release/deps/libnode115_staking-*.rlib | awk '/RELOCATION RECORDS/{s=$0}/insertion_sort_shift_left/&&s~/7jailing/{print s,$0}'
nm -S work/s07/base-out/release/deps/libnode115_staking-*.rlib | grep ' T .*1672ab96'
```
