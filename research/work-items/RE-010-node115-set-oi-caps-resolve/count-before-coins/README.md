# RE-010 #3920 · Which count stops setOpenInterestCaps before coin conversion?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `dex-registry`. Initial base `3c6247f897a87e8b44e247e16845c11f529dedf7`,
refreshed to `0b8b16fc79a5897a49d7274346362b524dcb8c4d` with no changes in this
crate or parent packet. Independent Rust, no external reference code.

## Static evidence

[Selected instructions and table slots](native.log) use linked ELF VAs.
FDE rows bound the searches. The two relative tables lie in the first LOAD,
where VA equals file offset. Both index the byte at the action pointer.

* Slot 7 at `0x60a7a8` selects `0x2c47826`. The call at `0x2c4786b` passes
  action +8 in RDX. At `0x2c66ff4` the qword at RDX +0x18 must be unsigned
  below 0x2711 to proceed. Otherwise the helper writes 0x158 and the header
  pointer. The caller branches at `0x2c4787d` to the error path, storing
  R13W at output +0x10 and 0xf at +0 before authorization.
* Slot 7 at `0x60a848` selects `0x2c48fb3` after authorization. The caller
  copies 32 bytes from action +8. The call at `0x2c49015` checks the same
  qword with unsigned `jbe` against 0x2710. Success forwards the header
  with 0x1a2. Failure writes 0x158 and branches via `0x2c49027` to
  `0x2c4a1b1`, bypassing conversion at `0x2c490a3` and apply at `0x2c4912b`.
  An unchanged oversized map already fails the first check.

The count interpretation follows the [existing conversion trace](../README.md)
and the [grouping helper](../../RE-010-i3924-action-dispatch-map-single-dex-wave5/README.md).
The [wire guard](../../RE-010-i3912-action-wire-len-guards-wave1/records.json)
already covers the standalone second helper. This change joins that guard to
`DexRegistry::resolve_open_interest_caps` in `src/dex-registry/src/registry.rs`.
An exact-size iterator gives the decoded map length without pulling an entry.
Callers must supply one item per key. The existing in-tree call uses a Vec.

## Offline results

[Before](before.log), 10,001 entries gave 104 (unknown coin) instead of
344 (invalid length), exit 101. [After](after.log), the same case consumes
zero items. At 9,999 and 10,000, conversion still visits the first missing
coin. These are conversion outcomes after the count check only. Three
synthetic lengths (2^32, 2^63 and usize::MAX) test width without allocations.
[Scratch controls](mutants.log) caught both an exclusive bound and signed
comparison, each exit 101. All 3 focused tests passed including the existing
40-record replay. All 42 crate tests passed including 2 doctests.

The Rust error projects the tag only. The caller still owns grouping,
authorization and empty-map policy. No captured code ran. No cleanup,
malformed pointers, full dispatch, compiled identity, masks or gate credit
claimed. Next trace mixed-DEX rejection through the grouping call before
joining it to authorization.

## Reproduce from the repository root

GNU binutils 2.42, Python 3.12.3, Cargo 1.97.1 (c980f4866), rustc 1.97.1
(8bab26f4f). Use `make index fde-index` outputs. Static excerpts omit
unrelated instructions and symbol labels.

~~~bash
set -eu
n=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $n" | sha256sum -c -
sha256sum "$n"
grep -E '^0x(2c47660|2c66fe0|24a4e60|2c4efa0|2c44900)\b' work/index/node-115-fde.tsv
readelf -Wl "$n" | grep LOAD | head -2
python3 - <<'PY'
import struct
with open("artifacts/node/115/hl-node", "rb") as f:
    for table in (0x60a7a8, 0x60a848):
        f.seek(table + 7 * 4)
        slot = f.read(4)
        print(hex(table), 7, slot.hex(), hex(table + struct.unpack("<i", slot)[0]))
PY
for range in 2c47671:2c476ae 2c47826:2c47883 2c66ff1:2c67014 2c47ebd:2c47f4c 2c48472:2c48506 2c48791:2c487aa 2c48fb3:2c49130 24a4e6e:24a4e86 24a4ecf:24a4ee8 2c4a1b1:2c4a252; do
    objdump -w -Mintel -d --start-address=0x${range%:*} --stop-address=0x${range#*:} "$n" |
    sed -nE '/^ [[:xdigit:]]+:/ {s/ +<.*$//;s/ +$//;p;}' |
    grep -E ' (2c476|2c4782|2c47835|2c478[67]|2c66|2c670|2c47ebd|2c47f47|2c48492|2c484e7|2c48503|2c487|2c48f[bc]|2c48fe7|2c48fdf|2c4901[5a]|2c4902|2c49036|2c4905|2c49070|2c490a|2c490b2|2c4912b|24a4|2c4a1e9|2c4a24)'
done
~~~

For the base failure append only the first new test
(`count_before_coin_lookup`) to `src/dex-registry/tests/oi_caps_resolve_emulated.rs`
on the base. Run the first command below with that test name appended.
The second new test references the new error variant. Logs retain raw
test output or suite summaries without compiler paths.

~~~bash
CARGO_TARGET_DIR=work/target/oi-count cargo +stable test --locked --offline --manifest-path src/dex-registry/Cargo.toml --test oi_caps_resolve_emulated
CARGO_TARGET_DIR=work/target/oi-count cargo +stable test --locked --offline --manifest-path src/dex-registry/Cargo.toml
set -eu
d=$(mktemp -d work/oi-mutants.XXXXXX)
mkdir "$d/src"
cp -r src/dex-registry "$d/src/"
ln -s "$PWD/research" "$d/research"
ln -s "$PWD"/src/{node115-date-time-display,node115-hip3-disabled-record,node115-hip3-disabled-state-codec} "$d/src/"
for cmp in 'caps.len() >= 10_000' 'caps.len() as i64 > 10_000'; do
    echo "$cmp"
    sed "s/caps.len() > 10_000/$cmp/" src/dex-registry/src/registry.rs > "$d/src/dex-registry/src/registry.rs"
    rc=0
    CARGO_TARGET_DIR="$d/target" cargo +stable test --locked --offline --manifest-path "$d/src/dex-registry/Cargo.toml" --test oi_caps_resolve_emulated count_ > "$d/result" 2>&1 || rc=$?
    sed -n '/^running 2 tests/,$p' "$d/result"
    test "$rc" = 101
    grep -q '1 passed; 1 failed' "$d/result"
done
~~~
