# RE-010 #3925 · Follower basis conversion before distribution writes

Component `vaults`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested reference `d619277610b8a5ca15d11e4ea573390b58e9b55d` includes
`7166da91e8d93de1d93387c94d319d64e88d5672` (borrow after rounding).
This change concerns the read of row +8 before that calculation.
Final base `e4901a04677c5dea8af4980e2e46089b05fd2ba4` leaves the tested paths unchanged.

## Evidence

Observations in `target.log` use original ELF virtual addresses. In the
parent distribution FDE, the loop saves RDX at `[rsp+0x48]`, computes
the weighted allocation and loads a qword from RDX+8 at `0x44aa13e`.
Bit 63 branches at `0x44aa145` to `0x44aaca9`, bypassing signed
`cvtsi2sd` and the fraction multiply. The cold block passes the 43-byte
unwrap diagnostic, location `l1/src/qtys/mod.rs:847:1` and vtable
`0x6493768`. Its +24 slot resolves to a formatter referencing
`TryFromIntError`. The call slot `0x64df6a0` resolves to `0x1680c30`
(see RE-002-node115-std-assert-link, core result unwrap_failed).
The continuation jumps to `ud2`. The normal path writes +16 at
`0x44aa3aa` and +8 at `0x44aa3e6` before looping at `0x44aa554`.

Inference from the parent and vaults-move-core-115 layouts follows the
unsigned carry check on +8 at `0x44aef96` and signed overflow check on
+16 at `0x44aefaa`. On carry, the returning path stores all ones at +8.
The existing signed API represents that bit pattern as -1. In
`src/vaults/src/distribute.rs` we preserve the raw bits and check that
the unsigned amount fits i64 before conversion to binary64.

Proof of change: With the new test alone the clamp returned normally
(`before.log`, exit 101). With the fix the test catches both conversion
panics (`after.log`, exit 0). For each synthetic slice the first basis
2^63 - 1 rounds to 2^63 under nearest-even, then halves to 2^62.
Gross payout 5,000,000 incurs zero commission on a loss. The second basis
has bits 2^63 or 2^64 - 1. Both that row and the next must stay untouched.

Test results: `checks.log` retains all 48 vault test counts and three static
tests. The parent slice check rejected a JS to JNS mutation in memory.
Rustfmt reported the same existing differences in integration.rs on both
revisions and passed for distribute.rs.

## Reproduce from repository root

Runtime logs: Offline source tests with the existing vault lockfile and
stable Cargo/rustc 1.97.1. Run the focused command with only the new test
on the reference and again with the source fix. Logs start at the running
test line. Static excerpts omit symbol annotations and retain original bytes.

```bash
export CARGO_TARGET_DIR=work/3925/target
cargo +stable test --locked --offline --manifest-path src/vaults/Cargo.toml --test integration distribution_stops_at_high_bit_basis_before_row_writes -- --exact --nocapture
echo exit=$?
cargo +stable test --locked --offline --manifest-path src/vaults/Cargo.toml
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_vault_distribute_and_map_115
make index fde-index
b=artifacts/node/115/hl-node
sha256sum "$b"
grep -E '^0x(44a97b0|44ae810|1680c30|4592980)\b' work/index/node-115-fde.tsv
readelf -rW "$b" | grep -E '064df6a0 |06493638 |06493780 '
for pair in 44aa090:44aa0cd 44aa123:44aa15c 44aa392:44aa3ae 44aa3c6:44aa3ea 44aa551:44aa559 44aaca9:44aacd0 44aacf5:44aacf7 459299b:45929ad 44aef87:44aefb4 44af1b0:44af1c3; do
  objdump -dw -Mintel --start-address=0x${pair%:*} --stop-address=0x${pair#*:} "$b" |
    sed -n '/^ [0-9a-f]*:/ { s/ *<.*$//; s/[[:space:]]*$//; p; }'
done
PYTHONDONTWRITEBYTECODE=1 python3 - <<'PY'
import json, struct, hashlib
from tests import test_vault_distribute_and_map_115 as t
data = bytearray(t.BINARY.read_bytes())
assert hashlib.sha256(data).hexdigest() == t.TARGET_SHA256
secs, relas = t._load_elf_tables(data)
off = lambda va: t._va_to_off(secs, va)
loc = 0x6493638
length, line, col = struct.unpack_from('<QII', data, off(loc)+8)
for va, n in [(relas[loc], length), (0x7db94c, 43), (0x7d9ce8, 15)]:
    print(hex(va), data[off(va):off(va)+n].decode())
print(hex(loc), line, col)
packet = json.loads((t.PACKET / 'evidence.json').read_text())
t._verify_evidence(data, secs, relas, packet)
i = off(0x44aa145)
assert data[i:i+6] == bytes.fromhex('0f885e0b0000')
data[i+1] ^= 1
try:
    t._verify_evidence(data, secs, relas, packet)
except AssertionError as err:
    assert str(err) == 'slice vault_distribute digest mismatch'
    print('0x44aa145 js -> jns rejected:', err)
else:
    raise AssertionError('mutant accepted')
PY
```

## Limits

The slice models iterator order. The test observes writes through Rust
unwinding only. Target execution, caller rollback, live reachability,
exact panic text, helper closure and compiled identity remain unverified.
No gate change. Next trace whether upstream amount limits exclude high-bit
totals before distribution.
