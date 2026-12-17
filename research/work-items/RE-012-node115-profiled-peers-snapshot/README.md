# RE-012 node #115 profiled-mutex Arc snapshot 0x4fbc8f0

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Issue #3927, node-runtime lane. Window component: **foundation**, see Ownership. Static analysis only.

**Result:** the complete 580-byte FDE `0x4fbc8f0..0x4fbcb34` equals the `build.sh` model body outside its 23
four-byte relocation fields: 92 bytes, 83 of which differ before linking. There are 0 non-relocation differences.
The 23 fields resolve to 12 distinct destinations, which pair one-to-one with the model destinations. The four
data operands hold equal constant bytes, 8 or 16 by operand width. The model LSDA call-site table equals
the target table, 9 call sites. One new window: `node115-fp-foundation-profiled-compute-4fbc8f0`.

## Observations, from offline.log and records.json

- The body takes the lock object in `rdi`. It reads the clock `0x5c842e0`, takes the byte lock at `[rdi]`,
  reads the clock again and computes wait seconds through `0x5c84210`, with +inf replaced by 0.0. It increments
  the strong count of the Arc at `[rdi+8]`, with `ud2` on overflow, and unlocks. It reads the clock a third time,
  computes the hold seconds and builds the arc, wait, hold tuple at `rsp+8`. When `[rdi+0x2d8] == 1` it
  calls slot `0x64e1028` with 50. It returns the Arc.
- Unwind pads drop the Arc through slot `0x64e5f80`. That slot holds `0x5a8baa0`, already registered as
  `node115-foundation-lock-shared-5a8baa0`. The pads also unlock.
- The only direct caller is `0x4f24140`, registered as the foundation "lock scope returning word". It references
  `base/src/lock_id.rs`. The only direct caller of that is `0x5a63100`, which references
  `node/src/connections.rs` lines 164 and 167.

## Model

The model uses the same workspace as the delay schedule packet, `RE-012-node115-delay-schedule-snapshot`. It adds
`peers_snapshot`, which calls `compute` with a closure that returns a clone of `state.shared`.
`ProfiledMutex::compute` is the shared form: `measure`, then a `timed` layer that returns the tuple, then
`finish_sample` with `allow` true and `sample_one_in`. `base::Shared` is a stand-in payload.
`base::release_shared` instantiates the Arc `drop_slow` for it in the base crate, so the node binary calls
it through the GOT, as #115 does. Without it the call is direct: 128/136 normalized instructions, scratch only.

## Ownership, inferred

The profiled-mutex `compute` body is generic library code. The closure only clones an Arc. The immediate
caller is a foundation lock scope, and the connections.rs caller is one level higher. The window is therefore
registered as `foundation`, not node-runtime. It adds no node-runtime credit. The Arc payload type
is unknown: the operand pairing shows only that both bodies call the Arc `drop_slow` of the field type
through the GOT.

## Reproduce

```
bash research/work-items/RE-012-node115-profiled-peers-snapshot/build.sh OUT
python3 -B research/work-items/RE-012-node115-profiled-peers-snapshot/verify.py --model OUT/hl --check
python3 -B research/work-items/RE-012-node115-profiled-peers-snapshot/verify.py --check
```

New code is MIT.
