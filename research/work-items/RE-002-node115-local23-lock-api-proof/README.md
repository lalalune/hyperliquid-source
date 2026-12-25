# RE-002 #3929 · lock_api guard handoff in broadcast notification

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source checkout `60f37a3dbb139b1a97a439870818732b3143ad35`.
All addresses are unrebased ELF VAs. The
[notification count packet](../RE-001-i3929-notification-count-guard/README.md)
left the corresponding unlock open. The callee releases the incoming guard
before either wake loop. Its cleanup can acquire a **fresh** guard on the
same address when a callback unwinds.

## Observations

The verifier reads three .eh_frame FDEs via their zPLR CIE and signed
PC-relative fields. [Raw checks](offline.log) include body hashes, selected
instructions, dynamic relocation destinations and half-open LSDA ranges.
The three bodies total 1,462 bytes. No byte normalization or compiled
window comparison is used.

* At 0x5a3d650 let A be the pointer loaded from the first argument. After
  the decrement at A+0x58 reaches zero, the byte CAS at A+0x28 attempts
  0 to 1. The contention edge preserves that address in r14 and restores
  rsi. Both paths store 1 at A+0x50 and call 0x5963c70 with rdi = A+0x10
  and rsi = A+0x28. The callee saves rsi in rbx and independently derives
  r14 = rdi+0x18, the same lock address.
* At count 32 the branch to 0x5963de0 spills rbx, then attempts 1 to 0
  at 0x5963de9. Failure calls through 0x64e0f38 with esi zero and rejoins
  at 0x5963def. The indirect wake at 0x5963e39 loops until 0x5963e23
  branches to the fresh 0 to 1 acquisition at 0x5963d14. Both acquisition
  paths put the address back in rbx via rax. On sentinel equality the
  other path sets [rsp+0x48] to 1 and releases at 0x5963e6c before the
  final wake at 0x5963ec5. Its slow release rejoins at 0x5963e76.
* LSDA 0x3db178 assigns the full and final callbacks distinct action-zero
  pads 0x596404f and 0x5964023. Both call 0x5cef960 with different
  register pairs, clear ebp and converge at 0x596407a. The full path also
  restores rbx from [rsp+8]. The full slow release and reacquisition
  share pad 0x5963fb1, which jumps to the same clear and restore.
  The queued assertion and final slow release share pad 0x5964077.
  Their bpl values are 1 and 0 respectively. At 0x5963ff9 zero skips
  the old guard's release CAS at 0x5964002.
* Before that test the cleanup calls 0x59479a0 with rsp+0x38. Its +0x10
  byte is the flag initialized to zero and set on sentinel equality.
  Nonzero returns immediately. Otherwise it loads the shared pointer at
  +8, adds 0x18 and acquires that mutex. Normal release at 0x5947a0c
  and the separate cleanup release at 0x5947a54 both use rbx. The latter
  follows the helper's own LSDA entry for 0x5947a1d. This explains why
  the two callback pads can both clear the original guard flag even
  though only the full batch needs the list cleanup lock.

## Attribution and limits

The assertion text and three RELATIVE-backed source locations match
`src/net-utils/vendor/tokio-1.53.1/src/sync/broadcast.rs` at 1054:29
and `src/util/wake_list.rs` at 35:9 and 36:9 within that crate. Compare
Sender::drop, close_channel, Shared::notify_rx and WaitersList::drop.
The inferred wrapper chain follows Tokio's loom/std/parking_lot.rs,
parking_lot 0.12.3 mutex aliases and raw_mutex.rs, and lock_api mutex.rs
lines 212, 504–505 and 703. The latter stores a mutex reference and
delegates release to raw.unlock(). The three acquisition edges resolve
to 0x5bb59d0 and five release edges to 0x5bb5650, consistent with
[prior slow-path evidence](../RE-002-node115-dep-vendored-crates-parking-lot-core-proof/README.md)
and the [linked release body](../RE-002-node115-parking-lot-link/README.md).

These names assume the source-compatible Tokio parking_lot adapter
and ordinary x86-64 Rust register preservation. The receiver relation
is local to these callers. The MIT OR Apache-2.0 manifest
`src/net-utils/vendor/lock_api-0.4.14/Cargo.toml` and net-utils lockfile
identify the independent build input. Neither 0.4.12 nor 0.4.14 is
uniquely established in #115. Equivalent inlining or a patched wrapper
remains possible. No build, target execution, feature graph, callback
identity, complete panic behavior or gate credit. Next compare an
independently built notify_rx including its LSDA under both wrapper pins.

## Offline replay

Tested with Python 3.12.14, pyelftools 0.33 and Capstone 5.0.7 in x86-64
detail mode. The controls redirect the first callback to the other valid
pad and change the cleanup mutex calculation by one bit in memory.
Both decode successfully and fail the corresponding semantic check.

```sh
p=research/work-items/RE-002-node115-local23-lock-api-proof
python3 -B "$p/verify.py" >work/recheck
diff -u "$p/offline.log" work/recheck
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```
