# RE-008 #3928 · Snapshot signer allocation and cleanup on #115

Linux x86-64, static only. Target artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested parent 989d665b6bf56d0d1cff0bdaa12b744fb720b766.

## Question and change

Can the signer projection retain its full collector and map comparison while
closing the shrink and growth mismatches in
[the prior build](../RE-008-staking-signer-rows-3dbfff0/)?

realloc.rs adds one GlobalAlloc method to the pinned MIT probe in memory.
The new layout selects plain realloc for natural alignment and rallocx with
log2 alignment otherwise. These are external declarations for object
comparison. Neither allocator nor node runs. verify.py reuses the signer and
reward packets' ELF readers, Rust builds, call plans and comparators. It
follows the emitted owners → map → shrink → Guard and map → collector →
reserve → finish_grow symbols. offline.log contains the new raw STT_FUNC
hex and complete RELA fields, plus all connected comparison counts.
MANIFEST.sha256 covers the other four files.

| Full FDE VA | Default realloc length | Raw equal | Placed | Fields |
|---|---:|---:|---:|---:|
| 0x4563680 shrink | 357 | 302 | 334 | 8 |
| 0x4520530 guard | outside prior comparison | 129 | 137 | 2 |
| 0x43bd550 growth | 349 | 217 | 233 | 4 |

All 648 raw equal bytes and 56 relocation bytes are accounted for. Across
the connected comparison 13 bodies agree after placement, 6,911 raw equal
of 7,288 bytes, 97 fields. This preserves the earlier ten matches.
These three foundation windows already exist. No new registry candidate,
gate change or additional coverage credit.

## Observations and placement

Capstone walks direct branches from the FDE entry at 0x4224b30. Calls at
0x4224d7a and 0x42254aa reach eligibility 0x3bcc5b0 and signer 0x3bcb9a0.
The independent eligibility call at 0x3bcc680 selects 0x4563680 for the
signer map's PLT32 at +0xda. The signer map has 28 differing raw bytes,
the collector 77. At 0x45636da the size shift is five, consistent with
32-byte rows. At 0x4563769 zero capacity selects the free path. Nonzero
capacity reaches a two-argument call at 0x4563775. Its null result reaches
the error service. The landing pad at 0x45637b9 calls the guard then resumes.
The signer's collector at 0x3dbfff0 also reaches 0x43bd910 then 0x43bd550.

The grow slot order comes from a separate 233-byte instance at 0x141af60,
checked against the compiled function and unwind information. Its four
GOTPCREL references bind rallocx, realloc, mallocx and malloc respectively.
The verifier checks the RELATIVE addends and independently compares a
second shrink and guard at 0x4563a70 and 0x4521cc0, including the same
realloc, error and free slots. memcpy and memmove use dynamic GLOB_DAT
symbols. The resume stub must reference the named JUMP_SLOT. Internal
allocator names are inferred from the compiled ABI and peer agreement,
consistent with [allocator evidence](../RE-001-alloc-boundary-63650-115/).
Their implementations remain external. The guard address itself is an
observed call binding. Identical helper shapes exist at other addresses.
The peer guard fails as a replacement even though its own body matches.

Only compiler RELA fields with zero operands and addend -4 are evaluated
using S+A-P (slot S for GOTPCREL, entry S for PLT32). No final mask.
The comparison checks CIE, FDE links, CFI and all 20 shrink LSDA bytes.
All three new comparisons have zero extra CFI nops. The log records the
four trailing CFI nops for the existing small sort. The checker rejects
a nonzero realloc field, single-byte changes, displaced bindings and wrong
extents. The default allocator control reproduces both old size failures.
Without sysroot remapping the bulk panic Location file length was 125
versus 91. The build maps rust-src to the compiler commit path and checks
the resulting records and referenced filename. No target bytes enter Rust.

## Limits and replay

The map names and concrete producer types remain inferences. Direct CFG
reachability does not establish runtime execution. The 938-byte dying_next
at 0x3905690 still differs at 769 non-field bytes. Other placement plans
from the signer packet are retained as observations. Long sort, allocator
internals, indirect edges, caller completeness and whole ELF remain open.
This is separate from the earlier whole-staking snapshot writer proof.

From repository root with rustc +1.95.0, Python, pyelftools and Capstone,
run the following. The log records rustc argv with SYSROOT standing for
the output of rustc +1.95.0 --print sysroot. No Cargo or network required.

~~~sh
p=research/work-items/RE-008-node115-close23-staking-proof
python3 -B "$p/verify.py" >work/close23.log
cmp work/close23.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

Two builds produced identical logs. make doctor passed.
make verify exited 2. Last output follows.
~~~
python3 tools/verify_packets.py
verify_packets: Packet file digest mismatch: src/node115-frame-stream/src/lib.rs
make: *** [Makefile:14: verify] Error 1
~~~

## Scope cross-check at the tested parent

Of 632 mapped inventory extents (including bracket and source leads),
606 have exact interval comparisons across components, including 423 in staking.
2 are extent mismatches and 24 lack either exact interval record.
The catalogue has 730 aligned staking rows across dependencies, 254 raw equal,
with 47741 raw differing bytes. Staking extent mismatches remain at
0x1f9ad20, 0x182ac30, 0x2fb0a00, 0x4221ca0, 0x1d793e0, 0x3d5dfb0.
Neither set establishes ownership completeness. The mapped, built and behavior gates stand. Identity remains false.
