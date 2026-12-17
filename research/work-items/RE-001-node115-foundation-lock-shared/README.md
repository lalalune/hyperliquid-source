# RE-001 | Shared captures in tracked lock operations

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `043140db1f03cf49f10d462436a5f385ad28abb3` with local changes.
The target was read statically. Only independent Rust probes were executed.

## Which object survives an unwind?

The [owned-capture comparison](../RE-001-node115-foundation-lock-owned/README.md)
left 25 large scopes open. Six decrement the strong count of a shared
allocation when the operation still owns an unconsumed capture. If it was
the last owner, they pass a pointer to the capture field to the slow path.
The two possible operation transfers agree in each wrapper. Each incoming
call clears the worker exemption.

| Scope | Field | Slow path | Caller location |
| --- | ---: | --- | --- |
| 0x29db050 | +8 | 0x2ee4040 | abci_state_info_handler.rs 838:41 |
| 0x29dd5e0 | +8 | 0x5a8baa0 | execution_state.rs 153:30 via 0x2502370 |
| 0x4f22400 | +8 | 0x5a8baa0 | execution_state.rs 153:30 via 0x5ab1c00 |
| 0x4f12d00 | +8 | 0x5a8e7c0 | consensus/server.rs 200:34 |
| 0x4f14910 | +8 | 0x5a8e7c0 | consensus/server.rs 472:31 |
| 0x4f25d60 | +16 | 0x5a8e7c0 | consensus/rpc.rs 175:36 |

The 221-byte forwarders allocate 48 bytes, initialize both counts to one,
copy 32 bytes of data and pass the lock at +16. They release the reference
returned in RAX after leaving the lock scope. Allocation failure frees a
buffer of capacity times five. The slow path at `0x5a8baa0` uses the same
stride, decrements the weak count and frees 48 bytes on the final weak
release. The [driver](driver.rs) preserves this transfer through an opaque
operation. It does not establish the contents of the protected slot, the
type of the five-byte records or the operation's behavior. Both forwarders
are retained as caller evidence outside the Foundation count.

## Larger allocation and layout limits

The cleanup at `0x2ee4040` walks three vectors at +16, +40 and +64 with
160-, 112- and 80-byte elements. It conditionally frees 96 bytes. The
[layout probes](layouts.rs) model only the observed drop behavior. The
first element type frees five byte buffers and a sixth optional one. The
middle frees two buffers and two trees. The last uses a buffer followed
by a hybrid map. The [existing L1Map](../../../src/node115-base/src/l1_map.rs)
with one-byte key and ordered set value reproduces the deque and tree
destruction paths. The complete large Arc slow path is still 553 versus
473 bytes. The target separately calls `0x2eea9c0` for the middle vector.
Neither that loop nor the enclosing slow path is credited. Application
types, field names, ownership of unexamined callers and payload logic
remain unknown.

## Checks

[Two offline builds](validation.txt) agree on the [compiler output](rebuilt.hex)
and [records](records.json). The six scopes cover 14,626 bytes, with 12,753
equal raw and all 12,658 outside masks equal. Eight additional dependency
bodies cover 1,126 bytes, with 976 equal raw and all 954 outside masks
equal. Five previously matched dependencies are rechecked separately.
The [verifier](verify.py) uses four-byte object relocations and checked
initial-exec TLS relaxation. It checks branch targets, helper and data
bindings, caller location forwarding and drop edges. It rejects changed
atomic releases, opcodes and split payload destinations, and detects
redirected displacements. The [tests](shared.rs) exercise worker-query and
operation unwind with and without a surviving owner.

121 of 140 large lock scopes now have relocation-qualified comparisons.
Nineteen remain open, as does full Foundation identity. Code is MIT.
Dependencies retain their respective licenses.

## Replay

```sh
p=research/work-items/RE-001-node115-foundation-lock-shared
for i in a b; do
    w=work/lock-shared-$i
    for pair in rate:occurrences rayon:pool; do
        CARGO_TARGET_DIR="$PWD/$w/${pair%:*}" cargo +1.95.0 build --release --locked --offline -j2 \
            --manifest-path "research/work-items/RE-001-node115-foundation-${pair#*:}/Cargo.toml"
    done
    bash "$p/build.sh" "$w/out" "$w/rate/release/deps" "$w/rayon/release/deps"
    python3 -B "$p/verify.py" "$w/out"
    bash "$p/test.sh" "$w/out" "$w/rate/release/deps"
done
```
