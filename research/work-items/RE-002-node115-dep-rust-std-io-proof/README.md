# RE-002 #3929 · Rust stdout line buffering in Linux x86-64 node #115

Foundation / rust-std / io. Can the published StdoutLock write_all body explain
both format-adapter calls and every displacement in the linked window?

Target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested checkout base `ada01a7998f7d37a75afc1b06bcb7a4d156f4fbf`.
All addresses are ELF virtual addresses before the PIE slide.

## Observations

Coordinator candidate `node115-std-5cab3b0` spans [0x5cab3b0, 0x5cab555).
The base catalogue already qualified 361 non-relocation bytes and counted
373/421 raw equal. The published object has 48 differing bytes within 15
four-byte fields. Replaying all 15 gives 421/421 equal with zero masks.
This upgrades the evidence for one existing window and adds no new extent.
The linked SHA-256 is `d1dc42ce6c26e996263faf39f0bcef70bacdebe12b3ae8328853c9cd6a0d647e`.

* The actual .eh_frame record at 0x13cda6c gives the 421-byte range.
  Capstone decodes 119 instructions with 17 internal jump targets on
  instruction boundaries, counting edges. The write_str and write_char
  adapter calls at 0x5ca5c30 and 0x5cad126 use GOT slot 0x64e1e08.
  Both source relocations name this exact StdoutLock method.
* Nine GOTPCREL fields bind memrchr, three memcpy references, StdoutRaw
  write_all, two panic helpers and two write_all_cold references. The ELF
  has both PLT and GLOB_DAT memcpy entries. Only the latter satisfies the
  object GOT reference. Three PLT32 fields reach flush_buf twice directly
  and _Unwind_Resume via its versioned PLT stub.
* Three PC32 fields bind two source locations and a literal. The location
  records match the source object's path relocations, lengths, lines and
  columns at stdio.rs 860/20 and buffered/linewritershim.rs 278/41.
  The nine bytes of `mid > len` occur 44 times in .rodata. Including the
  object's adjacent constants .150 and .154 selects one occurrence.
* At 0x5cab450 the buffered tail is compared with LF. The unequal branch
  skips the flush at 0x5cab45b. A successful cold write can jump from
  0x5cab52f back to the other flush at 0x5cab43c.

## Method and limits

The verifier checks build-provenance/provenance-115.json and the vendor
inventory against the ELF digest and .comment stamps. Neither inventory
list names a directory exactly std or rust-std. The inventory searches
z_vendor and z_forks paths and cannot exclude a private sysroot.
Rust 1.95.0 commit `59807616e1fa2540724bfbac14d7976d7e4a3860` and LLD
22.1.2 fit these observations. The proof uses the published Linux GNU
rust-std distribution (Rust MIT/Apache-2.0) via the std-census archive
hashes in offline.log. No fresh Rust build or complete build flags claimed.

The verifier takes helper addresses as hypotheses, checks eight surrounding
bodies outside their own object relocation fields, then derives GOT addresses
from unique relative relocations and imports from versioned dynamic records.
It writes S + A - P into a copy of the published object section, using the
resolved slot, stub, data or function VA for S and -4 for A. No displacement
is copied from the target. The literal placement assumes adjacent source
constants remained together. The result supports stock stdout buffering in
this window. Helper relocations beyond the two incoming calls, runtime symbol
interposition, unwind behavior, other io specializations and whole-node
equivalence remain open. Next follow the cold path's own relocation graph.

## Evidence

Change types: non-ui

Test results: Offline Linux AMD64, Python 3.12.3, pyelftools 0.32,
Capstone 5.0.7 x86-64, GNU ar 2.42, rustc +1.95.0. Run from repository root
with the authenticated ELF, FDE index and pinned toolchain installed.

```sh
make doctor
make verify
d=research/work-items/RE-002-node115-dep-rust-std-io-proof
python3 -B "$d/verify.py" > work/io-replay.log
cmp "$d/offline.log" work/io-replay.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Proof of change: The independent link calculation eliminates all 48 raw
differences. The final comparator rejects a one-byte shift of the first
flush destination and a changed LF immediate after input authentication.

Runtime logs: [Offline comparison](offline.log) records object digests,
field offsets, relocation types, destinations, encoded bytes, raw differences
and both controls. No captured code ran.
