# RE-008 #3928 | Full self-exit at zero minimum

Staking, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Independent Rust in src/node115-staking/src/delegation.rs with tests/self_exit.rs.
Before base a48b6a360802718c636c1e94511d371eaa6811bb, replay base
1075379de9dbd6b15b5976437eed3e717a63994f. The crate was identical on both.
The earlier 8478020bd0985d898c081f28991fa87cd62108ca work is separate.

## Observations

[static.log](static.log) retains selected ELF VAs and raw instructions.
The two-address headers are unwind ranges from work/index/node-115-fde.tsv.
File offsets in .text are VA minus 0x1000.

* 0x3c352a5 passes state +0xf0 to 0x4221510. The remaining amount
  is written at 0x42217f4. Zero reaches 0x3ce5a20, and only an empty
  inner map reaches 0x3ce53d0. On ring hits both decrement length +24
  (0x3ce5c65 and 0x3ce56d7). Success 0x1a2 reaches 0x42258d0 then
  the full 16+4 byte comparison. Unequal addresses skip the write.
* With the runtime row present, either null from the two +0xf0 lookups
  branches straight to 0x3c3586f. Only a hit compares unsigned against
  +0x308. Equality skips the store. The runtime ring writer and reader
  both call 0x4555050 on +0x288 and use 48-byte stride, +20 payload,
  +24 flag. A one gives 0x10c at 0x3c355d7. The no-lockup branch skips
  profile +80 but still reaches the runtime check.
* 0x3c3fc78 skips capture below the scheduled round. Both paths rejoin
  at 0x3c3fc85. With anchor zero the resolver at 0x3be6f50 switches
  from cutoff zero to 1800 at clock 2000. See the
  [history lookup](../../RE-008-node115-staking-crate-map/stake-history-cutoff/README.md).
  Permissionless admission passes the resolved stake prefix and a separate
  live state to 0x4224b30 via relocation 0x64e8d08. The owner filter
  checks profile presence, then a zero minimum bypasses self lookup
  (0x3d5d7c2). 0x42254aa via 0x3bcb9e0 projects the live +0xd0 profile.
  On a ring hit the 20 bytes at payload +60 are read at 0x3dc0270/7a.
* The accepted profile replacement at 0x3c3e9bc uses the same map,
  stride 112 and payload +24. Stores at 0x3cddadb and 0x3cddae5
  cover the signer. On the signer change path the time writes at
  0x3c3ec4c and 0x3c3ec53 cover runtime bytes 12 through 23 only.

## Evidence

Change types: non-ui

Proof of change: The Rust lookup previously collapsed absence into zero.
At minimum zero this let the owner redelegate immediately after full exit.
Both missing outer and missing inner rows now block. Tests also cover
non-self withdrawal, surviving amounts, unsigned equality, both delegation
modes and unchanged state on refusal. The permissionless view sees an
accepted signer change against the same old row at 1999. At 2000 the
scheduled zero limit takes effect. These observations support independent
runtime blocking and live profile projection for this path.

Test results: [before.log](before.log) has two failures and one pass.
[offline.log](offline.log) has three passes and 111 total staking passes.
The final fast-forward to 9e7c1d35aaa2625d810055d365f79b1e3e655c1b
added withdrawal queue coverage. All 113 staking tests passed on replay.
For the before run use the same test on the before base. From repo root run

```bash
C=src/node115-staking
W=work/w4/self-exit
cargo +stable test --locked --offline --manifest-path "$C/Cargo.toml" --target-dir "$W/build" --test self_exit -- --test-threads=1
cargo +stable test --locked --offline --manifest-path "$C/Cargo.toml" --target-dir "$W/build"
python3 -B -m unittest -v tests.test_node115_staking_delegation
```

Runtime logs: The logs omit compilation chatter and checkout prefixes.
The parent exact-record check failed, three other checks passed. The sole
record difference is Capstone 4.0.2 here versus 5.0.7 recorded. All 16
fresh facts and six controls passed. No parent files changed.

## Static replay

After make index fde-index, inspect the listed VAs in these ranges.
The controls invert each branch in memory only.

```bash
set -eo pipefail
B=artifacts/node/115/hl-node
sha256sum "$B"
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $B" | sha256sum -c -
objdump --version | sed -n '1p'
readelf -SW "$B" | grep ' .text '
readelf -rW "$B" | grep '^0*64e8d08 '
while read -r start end rest; do
  echo "$start $end"
  objdump -dw -Mintel --start-address=$start --stop-address=$end "$B" | sed -nE '/^ [0-9a-f]+:/ {s/ <.*//; s/[[:space:]]+$//; p;}'
done < <(grep -E '^0x(3c34fd0|4221510|3ce5a20|3ce53d0|3c3d480|3cdd700|3c3f780|3be6f50|3c3b2b0|4224b30|3bcc5b0|3d5d540|3bcb9a0|3dbfff0)\s' work/index/node-115-fde.tsv)
python3 -B - <<'PY'
from pathlib import Path
from struct import unpack
with Path("artifacts/node/115/hl-node").open("rb") as f:
    for va, opcode, target in [
        (0x4221817, "75", 0x4221859), (0x4221837, "75", 0x4221859),
        (0x3c3584d, "74", 0x3c3586f), (0x3c3585d, "74", 0x3c3586f),
        (0x3c35869, "0f83", 0x3c3598d), (0x3c355d0, "74", 0x3c355e1),
        (0x3d5d7c2, "0f84", 0x3d5d8d0), (0x3c3fc78, "72", 0x3c3fc85),
    ]:
        op = bytes.fromhex(opcode)
        n = 2 if len(op) == 1 else 6
        f.seek(va - 0x1000)
        raw = bytearray(f.read(n))
        def matches():
            off, = unpack("<b" if n == 2 else "<i", raw[len(op):])
            return raw.startswith(op) and va + n + off == target
        assert matches()
        raw[len(op)-1] ^= 1
        assert not matches()
        print(hex(va), opcode, hex(target), "matched, inverse rejected")
PY
python3 -B - <<'PY'
from tests.test_node115_staking_delegation import load_verify_module
import difflib, json
m = load_verify_module()
fresh = m.build_records(m.ElfImage(m.TARGET_BIN))
print(*difflib.unified_diff(m.RECORDS_PATH.read_text().splitlines(), json.dumps(fresh, indent=2).splitlines(), n=0, lineterm=''), sep='\n')
print('fresh facts', len(m.check_facts(fresh)), 'controls', m.run_negative_controls(fresh))
PY
```

## Limits

Synthetic valid rows and zero minimum. Chain configuration frequency,
any distinct queued profile mechanism, runtime unblock writers and
consensus snapshot publication remain unresolved. Next trace other writes
to runtime +24. No captured execution, masks, byte identity or gate claim.
