# RE-012 #3927 · Which peers survive a successful NV handshake?

Component `node-runtime`, Linux x86-64 node #115, linked ELF virtual addresses.
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `96a63ff7efac84a95eb6d0fcce20cb6c9a8d2b78`.

## Evidence

Change types: non-ui

Proof of change: [Selected instructions and relocation](target.log) join the
[parent's search](../README.md) to the [drained channel](../../RE-012-node115-gossip-nv-channel/README.md).
The FDE at 0x5a82670 bounds the caller inspection. The following are selected
normal paths, with field and branch names inferred from those packets.

* A failed dial can append to R12 at 0x5a8671f. After the delay, 0x5a86a77
  jumps straight to the shuffle at 0x5a85306.
* The matching greeting branch at 0x5a85c22 reaches 0x5a85d90. On that
  path 0x5a85f29..0x5a85f3d tests deque capacity and passes its pointer,
  capacity times four and zero through slot 0x64df4a0 to 0x635de30.
  This is consistent with releasing the allocation before channel creation
  at 0x5a861b3. The test is independent of unread length.
* Drained closure takes 0x5a8708a to 0x5a872ea, then the 0.1 second
  wait at 0x5a87a35. On completion the receiver and cache cleanup calls
  precede 0x5a8512c, which returns to 0x5a84b4c for fixed configuration.
  R12 becomes RBX+0x250 at 0x5a84ee8. The root slice goes to 0x5ba1c90,
  whose short copy moves four-byte elements in order at 0x5ba1d50.
  The caller **overwrites** capacity, pointer, head (zero) and length at
  0x5a84f56..0x5a84f68 before jumping to the shuffle. This establishes
  fresh selection independently of the allocator interpretation.

Test results: [Before](before.log) 4/5 passed, [after](after.log) 5/5 plus
the separate snapshot control. For roots [A,B], A fails and discovers C.
A half-range word keeps [B,C] in order, so B succeeds. Previously the next
attempt took C without a draw. Reusing the fixed snapshot now draws once
from [A,B] and selects A. A subsequent zero swaps [A,B] and selects B
with one draw, checking that even a remaining root cannot skip the shuffle.

Runtime logs: Both logs contain source hashes, stable versions, the exact
candidate command and raw test stdout. Build warnings on stderr are omitted.
Run from repository root with this revision's test on the base implementation
for the negative control and then on the patched implementation. The three
socket tests are excluded by exact name selection. Additional control and
static reproduction after `make fde-index` follow.

```bash
TMPDIR="$PWD/work/w7" cargo +stable test --locked --offline --manifest-path src/node-runtime/Cargo.toml --target-dir work/w7/build --test gossip_live_reload --quiet -- --format pretty --exact retry_from_initial_list_holds_snapshot_until_a_new_search
set -eo pipefail
elf=artifacts/node/115/hl-node
echo 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node' | sha256sum -c -
objdump --version | sed -n '1p'
grep -E '^0x(5a82670|5ba1c90|5646050|635de30)\b' work/index/node-115-fde.tsv
objdump -R "$elf" | grep '00000000064df4a0 '
objdump -wd -Mintel --start-address=0x5a82670 --stop-address=0x5a89535 "$elf" |
  sed -nE '/ 5a84b4c:/,/ 5a84b62:/p; / 5a84ee8:/p; / 5a84f2c:/,/ 5a84f70:/p;
  / 5a8507d:/,/ 5a85084:/p; / 5a850e2:| 5a85107:/p; / 5a8511a:/,/ 5a8512c:/p;
  / 5a85306:/,/ 5a85316:/p; / 5a854e2:/,/ 5a854ea:/p;
  / 5a85c06:/,/ 5a85c22:/p; / 5a85f29:/,/ 5a85f3d:/p; / 5a861b3:/p;
  / 5a86708:/,/ 5a8671f:/p; / 5a86a25:| 5a86a77:| 5a8708a:| 5a87486:/p;
  / 5a87a35:/,/ 5a87a4d:/p'
objdump -wd -Mintel --start-address=0x5ba1c90 --stop-address=0x5ba1dc1 "$elf" |
  sed -nE '/ 5ba1c95:| 5ba1cc5:/p; / 5ba1d50:/,/ 5ba1d5e:/p; / 5ba1d9f:/,/ 5ba1da6:/p'
```

The callbacks stand in for connection and discovery. The test models the
next attempt after drain, without running timers, sockets or captured code.
Reloadable callers still need `from_startup_at` on reconnect. No allocator
closure, byte equivalence, pinned 1.95.0 build or gate change is claimed.
Does a bootstrap error return to this same snapshot branch?
