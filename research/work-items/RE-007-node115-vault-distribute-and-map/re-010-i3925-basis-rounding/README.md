# RE-010 #3925 · Follower basis after full distribution

Component `vaults`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Before/after source reference `bfea22c21ce8bed0901fc32c44b49961e02ed5a5`.
The component and parent evidence were unchanged at the suite rerun on
`514d848c37fd4c689739e49fc3a56dbcf36e340f`.

## Evidence

Test results: 46 vault tests and three static tests passed in `checks.log`.
The parent packet's slice check also rejected a branch inversion in memory.

Proof of change: The parent packet maps the distribution loop in the
`0x44a97b0..0x44aad40` FDE. In `target.log` (ELF VAs), equal positive
close amounts produce 1.0 at `0x44a9ba7`. The loop saves the row pointer
at `[rsp+0x48]`, converts row +8 with `cvtsi2sd`, multiplies by that ratio
and truncates the in-range result at `0x44aa189`. The result participates
in profit at `0x44aa1a7` and survives in `[rsp+0x108]`. After the separate
signed +16 update, `0x44aa3c6` subtracts the positive deduction from +8.
`jae` skips the helper on no borrow. On borrow, after the indirect call
returns, `xor ecx,ecx` supplies zero to the +8 store at `0x44aa3e6`.

Runtime logs: Offline Rust only. With the new test alone, `before.log`
shows exit 101 at offset 3 (stored -1). With the writeback fix in
`src/vaults/src/distribute.rs`, `after.log` passes all four synthetic rows.
For B = 2^53, equity 2B and half weight, default nearest-even conversion
maps B + (1,2,3,4) to B + (0,2,4,4). Thus the expected basis remainders
are (1,0,0,0). The test also checks the unmodified deduction and net deposit.

## Reproduce from repository root

GNU binutils 2.42, Python 3.12.3, stable Cargo and rustc 1.97.1.
Use the existing vault lockfile. Run the focused test first with only the
integration test added to the reference, then with the source fix included.
Logs retain the test output from the running-test line onward.

```bash
export CARGO_TARGET_DIR=work/3925/target
cargo +stable test --locked --offline --manifest-path src/vaults/Cargo.toml --test integration distribution_basis_rounding_at_binary64_integer_boundary -- --exact
cargo +stable test --locked --offline --manifest-path src/vaults/Cargo.toml
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_vault_distribute_and_map_115
make index fde-index
b=artifacts/node/115/hl-node
sha256sum "$b"
grep -E '^0x(44a97b0|4524e40)\b' work/index/node-115-fde.tsv
readelf -rW "$b" | grep '064e4ea8 '
for pair in 44a9b6f:44a9bb4 44aa0bb:44aa0c0 44aa13e:44aa1aa 44aa392:44aa3ea 4524ebd:4524ec5; do
  objdump -dw -Mintel --start-address=0x${pair%:*} --stop-address=0x${pair#*:} "$b" |
    sed -n '/^ [0-9a-f]*:/ { s/ *<.*$//; s/[[:space:]]*$//; p; }'
done
for addr in 459010 459360 458e50; do
  printf '0x%s ' "$addr"
  od -An -tx8 -j "$((16#$addr))" -N8 "$b"
done
PYTHONDONTWRITEBYTECODE=1 python3 - <<'PY'
import json
from tests import test_vault_distribute_and_map_115 as t
data = bytearray(t.BINARY.read_bytes())
secs, relas = t._load_elf_tables(data)
packet = json.loads((t.PACKET / "evidence.json").read_text())
t._verify_evidence(data, secs, relas, packet)
off = t._va_to_off(secs, 0x44aa3c9)
assert data[off:off+2] == b"\x73\x16"
data[off] ^= 1
try:
    t._verify_evidence(data, secs, relas, packet)
except AssertionError as err:
    assert str(err) == "slice vault_distribute digest mismatch"
    print("0x44aa3c9 jae -> jb rejected:", err)
else:
    raise AssertionError("mutant accepted")
PY
```

## Limits

Static excerpts retain instruction bytes and omit symbolic annotations.
The three constant VAs equal file offsets in .rodata. Field roles follow
the parent map. The fixtures assume nonnegative signed-range basis and
default rounding. No claim about live reachability, negative input at
`0x44aa145`, helper side effects, compiled identity or gate completion.
Next trace the reporting path through `0x4524e40` on borrow.
