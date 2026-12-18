# RE-008 #3926 — What does 0x5a59800 release during RPC cancellation?

Consensus, Linux x86-64 node #115, ELF VAs. Target
`artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `30be77056b`. One new complete FDE
`[0x5a59800,0x5a59a36)`. The Rust object agrees at 527/566 raw positions
and 514/514 outside 13 four-byte relocation fields. Identity stays open.

## Observations

The caller `[0x5a79730,0x5a7b155)` references `node/src/consensus/rpc.rs`
218:31 and `node/src/consensus/server.rs` 481:22. Initial entry and resume
compute `r15 = rbx + 0x90` at 0x5a79774 and 0x5a797d1. Both 0x5a7a674
and 0x5a7b110 call this destructor with r15. [offline.log](offline.log)
records decoded operands and bytes. Offsets below use the inner pointer.

* The dispatch byte is at +0x92 (outer +0x122). Values other than 3
  and 4 reach the return at 0x5a5995f without releasing these fields.
* In state 3, outer +0x180 and +0x178 become inner +0xf0 and +0xe8.
  When the former is 3, the latter selects a byte allocation at +0xa8
  for 0 or a handle at +0xe0 for 3. The handle path attempts a locked
  0xcc to 0x84 transition and on failure calls through slot +0x20 of
  the table reached via handle +0x10.
* In state 4 the three words at +0xb0 are the vector passed to 0x5862980
  at 0x5a7a312 (outer +0x140). Each pointer goes to 0x5b0aa00 before
  a 0x2a00-byte free. If that call unwinds, 0x5a59977 frees the current
  allocation and 0x5a5999d drops subsequent boxes via 0x5b133d0.
  Vector storage uses capacity times eight. Both paths clear +0x91.
* The caller clears outer +0x120 at 0x5a7a157 and sets then clears
  +0x121 around the queue length check at 0x5a7a267 and 0x5a7a27e.
  Inner +0x90 gates cleanup of the optional vector at +0x70. Zero
  and the high-bit-only capacity skip the free. The size multiplier is
  20. The byte buffer at +0x58 is released last.

## Reconstruction and controls

The two waits fit a nested Tokio JoinHandle followed by futures-util
SelectOk over pinned boxed RPC futures. The probe combines the MIT
producer and request probes with [race.rs](race.rs). The generator in
[build.sh](build.sh) retains the opaque storage and poll boundaries of
those probes. It uses a fallible output shape so SelectOk can own the
queue. The actual result payload is outside this drop comparison.
The conditional move models a drop flag. The lookup result, branch
predicates and input to the producer are independent opaque values.
The probe does not reconstruct how addresses are chosen.

[census.json](census.json) records both body hashes, comparison, RELA
fields, target bindings and five LSDA sites. [bodies.bin](bodies.bin)
is the unmodified Rust STT_FUNC. The checker requires addend -4, PLT32
or GOTPCREL, consistent symbols, matching target operands, and exact
bytes after conditional placement. The linked probe and object also
match the target unwind comparison including CFI and LSDA. All 566
single-bit changes are rejected by byte or destination checks, as are
both one-byte extent changes. The move control consumes the option on
the nonempty branch and swaps the flags, missing six unmasked bytes.
The 21-byte address control misses eight. Both retain the same extent.

The producer at 0x5b311b0 and this drop resolve to the same two promoted
symbols in the linked probe. The replay compares those helpers, the
vector at 0x5b15ac0, the request at 0x5b279e0 and its connect, write,
read, client and optional stream helpers. These supporting comparisons
earn no additional coverage. The initial build with the old stream
symbol produced a 1224-byte promoted request against 1284. Selecting the
stream symbol from this feature set for the same noinline constraint
restored the comparison. The constraint is a build choice.

## Reproduce

Run from the repository root on Linux x86-64 with rustc 1.95.0, LLVM
22.1.2, Python 3.12.3, pyelftools 0.33 and Capstone 5.0.7. The script
checks the locked net-utils graph and compiles offline. The allocator
imports remain unresolved in the static probe. No executable is run.

```sh
set -eu
p=research/work-items/RE-008-i3926-rpc-race-5a59800
(cd "$p" && sha256sum -c MANIFEST.sha256)
for n in 1 2; do
    d=work/rpc-race-5a59800-$n
    bash "$p/build.sh" "$d"
    python3 -B "$p/census.py" "$d" >"$d/replay.log"
    cmp "$p/offline.log" "$d/replay.log"
done
objdump -d -Mintel --start-address=0x5a59800 --stop-address=0x5a59a36 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5a79730 --stop-address=0x5a7b155 artifacts/node/115/hl-node
```

The handle vtable target, deeper allocator and runtime code, timer
closure, global placement, original source types and full ELF remain
open. Next compare the selection poll at 0x5862980, especially the
inline error cleanup and its transfer to the last-error return.
