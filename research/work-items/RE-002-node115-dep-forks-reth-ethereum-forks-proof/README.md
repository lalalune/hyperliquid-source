# RE-002 #3929 · #115 reth-ethereum-forks caller boundary

Linux x86-64 node SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `1ea8993f74015a72e62f4db038bac89fd5754044`. All changes belong to this packet.
Static ELF reads and independently authored MIT Rust object compilation only.

## What the target establishes

The [vendor inventory](../RE-002-node115-vendor-inventory/inventory.json) lists
only src/hardforks/mod.rs for this local fork. The [build record](../RE-002-build-provenance/provenance-115.json)
places the directory evidence at file offset 0x44eb36. The 48-byte path there
is referenced by R_X86_64_RELATIVE at 0x64be9b0 with length 48, line 150 and
column 20. The bounds branch at 0x5bd5548 reaches its LEA at 0x5bd5638
in the insert FDE. Replay independently rechecks the [wave 6](../RE-002-i3929-zforks-byte-matches-wave6/)
archived insert against that ELF (1,152 literal bytes of 1,224, 18 fields).
This is existing credit. The [prior audit](../RE-002-node115-private-forks-provenance/)
lists reth v2.3.0 and v2.4.1 as leads. The line and generated code leave
the commit, private patch set, lockfile, features and actual build flags open.
No upstream checkout or public source identity is assumed.

The [fee history packet](../RE-011-node115-fee-history-base-fee-params/) already
identified Paris, Shanghai and Cancun. Here the full predecessor chain is
reconstructed through seven internal GOT edges. In FDE 0x4345010 the call at
0x4345366 uses slot 0x64ea6f8 to pair7. Each nonbase pair calls the previous
pair before inserting its own two keys. The receiver is at +0x380 of a
0x3b0-byte builder. Key names follow the insert LEAs at 0x5bd51d5 and
0x5bd51e0 through the size and relocated pointer tables. In normal return
order the eight complete caller FDE candidates are as follows.

| Pair | ELF start | Bytes | Keys in call order |
|---|---|---:|---|
|0|0x5bcc6c0|240|Frontier, Dao|
|1|0x5bcce70|274|Homestead, Tangerine|
|2|0x5bcc9f0|274|SpuriousDragon, Byzantium|
|3|0x5bccb10|274|Constantinople, Petersburg|
|4|0x5bccd50|274|Istanbul, MuirGlacier|
|5|0x5bcc7b0|274|Berlin, London|
|6|0x5bccc30|274|ArrowGlacier, GrayGlacier|
|7|0x5bcc8d0|287|Paris, Shanghai|

The first 14 calls pass tag 2 and value zero. Paris writes tag 0 and
zeros +16 through +55, leaving +8 unspecified. Shanghai passes tag 4
and value zero. The enclosing caller then adds Cancun (16, tag 4, zero)
at 0x43453a2 before calling through 0x64ea700 to 0x5bccf90. Block, TTD
with absent optional block, and timestamp are inferred from the prior niche
model. Call order alone does not establish the stored order or network rules.

## Comparison and limits

Candidate attribution is vendored reth-chainspec builder callers of
reth-ethereum-forks. None overlaps the base catalogue's 111,685 windows.
No additional Location attribution, registry edits or gate changes.
The probe models opaque fields, ownership moves and call boundaries.
An 8-aligned builder produced 249 bytes for pair0 versus 240. Aligning to
16 reproduced the stack layout, without uniquely proving the original type.
The Rust ABI externs and local insert/dispose boundaries are compilation
probes, with no linked implementations claimed.

The verifier reads the actual .eh_frame_hdr entries and PC-relative FDE
ranges, decodes every wrapper including cleanup blocks and checks local
jump destinations. compiler.hex contains concatenated raw object sections
in pair order, with compiler zeros intact. offline.log gives byte offsets
and hashes and each decimal offset, ELF kind and hex destination. Each
field is four bytes with addend -4. Kind 4 PLT32 checks direct insert,
cleanup 0x5bce630 and unwind PLT targets. Kind 9 GOTPCREL checks predecessor,
memcpy and panic cleanup slots. The dynamic entries resolve to the preceding
FDE, imported memcpy, 0x1680cab or imported _Unwind_Resume via its PLT.
External runtime bindings, cleanup semantics, LSDA equivalence, linked
placement and private helper bodies remain open. All eight raw functions
differ (208 bytes total). All 1,851 bytes outside 80 fields agree across
2,171 bytes. The 80 target destinations are checked separately against
the observed graph. No target bytes are written into compiler output.

## Evidence

Change types: non-ui

Test results: From the repository root on Boat Linux AMD64, make doctor
and make verify passed on the base. Reproduce the packet with the commands below.
The compiler command and versions are recorded in the log. No Cargo downloads.

```sh
p=research/work-items/RE-002-node115-dep-forks-reth-ethereum-forks-proof
python3 "$p/verify.py" >work/forks-replay.log
diff -u "$p/offline.log" work/forks-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: Eight reconstructed callers and 16 insert edges, plus
the enclosing Cancun edge. The outer FDE is excluded from byte counts.

Runtime logs: [Offline replay](offline.log) includes two in-memory mutations.
The Paris immediate at 0x5bcc947 fails literal comparison. Changing the
predecessor displacement at 0x5bcc919 fails destination validation even
though that byte is excluded from literal comparison. An initial test at
0x5bcc918 hit the ModR/M byte and failed the literal check instead.
