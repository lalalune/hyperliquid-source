# RE-010 #3924 · DEX reserve rounding during restoration

Action-dispatch, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base and control runs used cd9628b8f62e20019b5b5969c2f11e33c5a5b672.
The final run used 1d0fad175b166ce73dc2ba7ffa9a5a0f23fe8720 plus the
ledger test. No action-dispatch changes intervened.

## Observations

`target.log` retains selected ELF VA instructions and data without masks.
The mode-4 call at 0x2a841df uses relative slot 0x64e7178 for 0x447c3b0.
On the ordinary present-row path the +0x48 word goes through cvtsi2sd,
mulsd with 0x4590b8 and cvttsd2si. Neither finite product below reaches
the upper clamp. The subtraction at 0x447c57e feeds the positive selection
at 0x2a841eb and zero exit at 0x2a84410. See the parent packet for the
surrounding route, protected users and transfer units.

With nearest-even binary64, 99,999,999,999,999 leaves one unit at a base
of 100,999,999,999,999. Scaling both magnitudes to the second fixture
(999,999,999,999,999 and 1,009,999,999,999,999) leaves zero. Both inputs
convert exactly. The second product rounds up to the integer before
truncation. One more unit of base restores a 100-wei spot credit.
The parent moves.tsv uses only 0, 3, 100 and i64::MAX as baselines.

Static review via `git show` of origin/review-11149
7adac285933c50483f273e3400e0e67514ae64f7 found the same Risk::available
and ledger tests. Its additional ledger access and order wrappers are
separate work. The three cited call sites reach preparation and restoration
as shown in target.log. Caller state and wrapper integration remain unchecked.
No PR code ran.

## Offline replay

From repository root, GNU binutils 2.42 and Python 3.12.3, capture stdout
of this block as target.log. The ranges use the parent packet's FDEs as
decode anchors. Only selected instructions are retained.

```sh
b=artifacts/node/115/hl-node
sha256sum "$b"
readelf -rW "$b" | grep 064e7178
objdump -d -Mintel -w --start-address=0x447c3b0 --stop-address=0x447c612 "$b" |
  sed -n '/ 447c43d:/,/ 447c4a3:/p; / 447c4cf:/,/ 447c4fb:/p; / 447c57b:/,/ 447c581:/p'
objdump -d -Mintel -w --start-address=0x2a83ef0 --stop-address=0x2a8498e "$b" |
  sed -n '/ 2a841da:/,/ 2a841f4:/p; / 2a843e1:/,/ 2a84410:/p'
objdump -d -Mintel --start-address=0x23ed053 --stop-address=0x23ed058 "$b" | grep call
objdump -d -Mintel --start-address=0x2c3217c --stop-address=0x2c321c0 "$b" | grep call
readelf -lW "$b" | grep LOAD | head -1
python3 - <<'PY'
import struct
with open('artifacts/node/115/hl-node','rb') as f:
    for va in (0x459010, 0x459360, 0x458e50, 0x4590b8):
        f.seek(va)
        raw = f.read(8)
        m, = struct.unpack('<d', raw)
        print(hex(va), raw.hex(), m)
for n in (99_999_999_999_999, 999_999_999_999_999):
    print(n, (n*m).hex(), int(n*m), n*101//100)
PY
```

On each tree run the following with installed stable Rust 1.97.1.
The pinned 1.95.0 was absent and rustup could not write its temporary
directory. No toolchain changes were made. Logs retain test stdout only.
Dependency cfg and dead-code warnings went to stderr.

```sh
export CARGO_TARGET_DIR=$PWD/work/worker4/target
cargo +stable test --offline --locked --quiet --manifest-path src/action-dispatch/Cargo.toml --lib account_preparation -- --test-threads=1 --format=pretty
```

For control-before.log and control-after.log repeat in disposable trees
with this one substitution before testing.

```sh
sed -i 's|(self.baseline as f64 \* 1.01) as i64|(i128::from(self.baseline) * 101 / 100).min(i128::from(i64::MAX)) as i64|' src/action-dispatch/src/account_preparation.rs
```

Before, 11/11 passed both ways. After, 12/12 passed with unchanged
production code and 11/12 with integer arithmetic (exit 101). Only the
new test detected the excess debit. No compiled comparison, runtime node
execution or gate claim. Next check nonempty position requirements at
the same boundary.
