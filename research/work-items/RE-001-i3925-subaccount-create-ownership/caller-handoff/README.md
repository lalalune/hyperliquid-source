# RE-010 #3925 · Creation result ownership at the action handler

Vaults. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 0c495d02e5dd26bd543e4acb780ff077ee3c8000. MIT, offline.

## Reproduce

Repository root, Python 3.12.3, binutils 2.42 and rustc 1.95.0.
Standalone std only. Two clean optimized builds must compare equal.

```sh
d=research/work-items/RE-001-i3925-subaccount-create-ownership/caller-handoff
(cd "$d" && sha256sum -c MANIFEST.sha256)
bash "$d/run.sh" | cmp - "$d/offline.log"
```

## Evidence

The parent stopped at the returned row. [check.py](check.py) now feeds
the actual 112-byte synthetic-memory snapshots from those 160 static
creation replays into the caller after ELF VA 0x285cbb8, slot 0x64e6a48.
The action handler FDE spans [0x285c7e0,0x285d19b). See
[offline.log](offline.log) for helper extents, raw inputs and outputs
and objdump. Each numbered line gives actor + creation buffer, then
128 response bytes (cd fill), two 20-byte keys and release pointer
and capacity (zero-filled if absent). No normalization.

* Only the 16-bit tag 418 reaches 0x285cbd1. R12 and R14 retain
  capacity and pointer across reuse of the result buffer. The two
  calls through 0x64e6a50 use the incoming actor from RBP then the
  returned child at result+32. A synthetic actor distinct from the
  embedded master distinguishes their sources.
* With equal zero settings and absent optional groups the child goes
  through both hash calls and the +0x968 vacant and +0x3f0 entry
  handoffs. 0x285d146 releases by capacity, then 0x285d166 sets
  response tag 7 with the child at +1. On modeled landing at
  0x285d17d the same allocation is released without publication.
  See [LSDA evidence](../duplicate-unwind/README.md).
* 0x285ce26 instead forwards all 112 bytes to response+16 under
  tag 15, preserving bytes 1..15. This path performs neither lookup
  nor caller release. The replay observes physical bytes including
  fill and padding without assigning those bytes semantic meaning.

## Comparison and limits

[Independent Rust](handoff.rs) agrees on 166/166 outputs (43 successes
and 117 errors from creation, plus six synthetic boundary cases with
tags 162, 417, 418, 419, 65535 and zero capacity at 418). All 45
successes also pass the separate landing check. Four byte controls
distinguish child tail, capacity, residual tail and high tag byte.

The caller starts with a reconstructed stack and stops before the
epilogue or resume call. Settings, hash, table helpers and release
are ABI hooks. The landing branch injects exception state after both
lookup hooks. No allocator, native unwinder, table effects, compiled
identity, registry or gate claim. Parent creation assumptions apply.
Next exercise the settings mismatch path and inspect the child key
and inherited fields at 0x285cfab.
