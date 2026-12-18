# RE-001 node #115: a lock scope whose closure owns a tokio sender

Issue #3906, component `foundation`. Node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis and compilation only; neither
the probe nor the node is executed.

**Result.** The complete 2,561-byte `.eh_frame` FDE `0x4f1c5a0..0x4f1cfa1` (one of the eight `lock_id.rs` scopes
the issue lists) equals one `LockId::track` instance of the probe outside its 80 relocation fields: all 2,217
non-relocation bytes are equal, 2,241 bytes are equal before linking, and the exception table (168 bytes) is equal.
The eight GOTTPOFF fields carry the psABI initial-exec to local-exec rewrite, checked by the registry. One new window,
`node115-foundation-lock-sender-scope-4f1c5a0`. The relocation fields are resolved from the node, not linked.

## Observations (records.json, offline.log)

- The scope takes the lock in `rdi`, a pointer to a 32-byte closure environment in `rsi`, the Rayon flag in `edx`
  and the caller `Location` in `rcx`. With tracking off it tail-jumps to `0x4fca1c0`
  (registered as `profiled_rw_lock::compute_write::{{closure}}`) with the same pointer; with tracking on it calls it.
- The extra code against the matched scopes of [lock-snapshot](../RE-001-node115-foundation-lock-snapshot/README.md)
  is an unwind path that drops the environment: the sender count at channel `+0x1f0` is decremented, on the last
  sender `list::Tx::close` (`0x581b8c0`) is called and the receiver waker at `+0x100` is woken, then the channel
  `Arc` is released through the GOT (`drop_slow` at `0x5a8bd00`). This is tokio 1.53.1 `chan::Tx::drop` inlined.
- `tx_count` at `+0x1f0` fits the bounded channel; the unbounded one puts it at `+0x1c8`. The list block header at
  `+0x300` gives 32 slots of 24 bytes, so the channel item is 24 bytes.
- Every operand resolves consistently: 54 reach FDE starts (10 calls, 34 GOT loads, 10 function addresses), 4
  reach imports, 8 thread-pointer
  offsets are `-0x1180` (held stack) and `-0x488` (Rayon worker), as in the lock-snapshot packet. The 7 constants and
  3 strings equal the node bytes. The 4 panic locations are `base/src/lock_id.rs` 73:43, 98:27, 108:43 and 115:74;
  the reconstructed file has other line numbers, so `rebuild.py` checks the source text at each probe location
  against the lock-snapshot token table instead.

## What the probe needs

`build.sh` reuses the lock-snapshot build: the `lock_id.rs` of its integration inputs with the two `to_vec`
snapshots, the lock-worker `lib.rs` and the lock-scopes driver. It adds the four changes below. The effect stated for
each was seen in scratch builds during exploration; those builds are not part of the replay.

1. `scope.rs`: `chans::drive2`, whose `#[inline(never)]` closure captures `(&[u64; 2], [u64; 2], Sender<Item>)` and
   calls `work(env)`. Without `#[inline(never)]` the scope copies the environment and calls instead of tail-jumping.
2. `chanbase.rs`, an upstream crate that defines the 24-byte `Item` and drops a `Sender<Item>`, so the channel
   `Arc::drop_slow` is reached through the GOT after ThinLTO, as in the node. With `Item` local the call is direct.
3. An unbounded `Sender<Item>` dropped in `drive2`. It gives `list::Tx<Item>::close` a second caller, so `close`
   stays out of line and `chan::Tx::drop` inlines into the scope. Without it `Tx::drop` (581 bytes with `close`
   inlined) stays out of line. This is a build device, not a claim about the node.
4. `#[inline]` on `TrackingDetails::capture` for `()`. Without it the drop-owning scopes of this probe test the
   tracking flag with `cmp byte [rdi+0x20], 1; jne` instead of the node `cmp byte [rdi+0x20], 0; je`; that was the
   only difference left (2 bytes). With it all 13 scopes of the build test the flag the node way and the sizes of
   the other 12 scopes equal those of the lock-snapshot build, whose 2,431-byte extra scope this driver replaces
   (offline.log lists the sizes and the compare bytes).

The lock-scopes driver also loses its snapshot extra scope: adding a fourteenth instance made every scope of this
build drop its inlined lock helpers (about 500 bytes each).

## Inferences and unknowns

- `Item`, the `[u64; 2]` word pair and the reference are layout stand-ins; the node names are not known. That the
  sender is `tokio::sync::mpsc::Sender` follows from the inlined drop and the channel layout, not from a symbol.
- The payload is a node-runtime closure; this window credits only the foundation `track` body, like the other
  scopes of the lock packets.
- Not matched: the seven other scopes of the family. Their environments own other values: `0x4f18bd0` (2,602 B)
  drops an `Option` whose payload holds a `String` and an `Arc` (Arc first) laid out String, word, Arc, which no
  tuple or enum of those three fields reproduced; `0x4f0f310`, `0x4f122c0`, `0x4f152a0`, `0x4f23720`,
  `0x4fb98f0` and `0x4fba2f0` call out-of-line drops (`0x4f34080`, `0x5b0c670`, `0x5245460`, `0x5861530`).

This packet closes no gate.

## Reproduction (from the repository root)

```sh
bash research/work-items/RE-001-node115-foundation-lock-sender-scope/build.sh "$(mktemp -d)/b"   # needs the crates of the lock packets in the local cargo cache
python3 -B research/work-items/RE-001-node115-foundation-lock-sender-scope/rebuild.py --build <that dir> --no-compile
python3 -B research/work-items/RE-001-node115-foundation-lock-sender-scope/rebuild.py
python3 -B -m unittest tests.test_node115_foundation_lock_sender_scope
```

`rebuild.py --build DIR` fails if the build differs from `body.bin` and `records.json`; without `--build` it
compares the stored body with the node again. [offline.log](offline.log) is the raw output of these commands.
New code is MIT.
