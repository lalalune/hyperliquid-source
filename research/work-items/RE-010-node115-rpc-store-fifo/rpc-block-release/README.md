# RE-011 #3922 block FIFO cleanup before and after the 376-byte move

Component evm-rpc, Linux x86-64 node #115 only, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ba06e24a5881c3737c6d2bbea31678436501b505. Static ELF VAs, ends
exclusive. Can one Rust ownership model explain the two different
parent destructors reached from the block store?

## Reproduce

From root on Linux x86-64 with fresh work/i3922/tx and work/i3922/block.
Use rustc 1.95.0 (59807616e), LLVM 22.1.2, Python 3.12.3, pyelftools
0.33 and Capstone 5.0.7. The adjacent packet provides its locked offline
allocator build and LSDA reader. Only independent library tests execute.

    p=research/work-items/RE-010-node115-rpc-store-fifo
    b=$p/rpc-block-release
    bash "$p/rpc-tx-release/build.sh"
    bash "$b/build.sh"
    python3 -B "$b/replay.py" > work/block.log
    diff -u "$b/offline.log" work/block.log
    sha256sum -c "$b/MANIFEST.sha256"

Use the existing MIT RE-008-node115-consensus-writer-depth/cleanup.rs
unchanged (digest in log), compiled as cdylib with 16 codegen units,
ThinLTO, opt-level 3, checked overflow and tikv-jemallocator 0.6.0.
Read the saved objects. No captured binary or cdylib is run.

## Evidence

Change types: non-ui

Proof of change: The catalogue lists node115-fde-twin-57e5570 and
node115-fde-twin-4dfd240 with relocation destinations unverified.
The mutation [0x57e6d40,0x57e70f4) has a zPLR FDE at 0x137b210.
Its LSDA at 0x3cfbb0 distinguishes two ownership states.

* Entry call 0x57e6d82 lands at 0x57e70c3. It passes the incoming
  pointer saved in r12 to 0x57e5570.
* At 0x57e6dad memcpy copies 0x178 bytes from r12 to rsp+144.
  The bounds branch 0x57e6e62 reaches 0x57e70a8. The call at
  0x57e70bb lands at 0x57e70d6 and passes rsp+144 to 0x4dfd240.
  The other bounds call at 0x57e70a2 has no local pad.

Both destructors release a vector with 32-byte elements through
0x64df4a0 then tail-call on +24. Their calls during unwind have
action-1 pads at 0x57e70d0 and 0x57e70ee. Both normal replacement
and eviction call the shorter parent directly at 0x57e6edf and
0x57e6fd3. The different code lengths alone do not imply two layouts.

Runtime logs: offline.log preserves original caller bytes, all six
call-site rows, object symbols and RELAs, raw and placed bodies, and
the two negative results. For each GOTPCREL or PLT32 operand compute
the bound slot or function VA minus four minus field VA. No masks.

| Complete FDE start | Rust cleanup | Raw | Placed |
|---|---|---:|---:|
| 0x57e5570 | Block | 37 | 44 |
| 0x57e26f0 | Parent | 420 | 443 |
| 0x57e4ba0 | optional Qc | 180 | 187 |
| 0x57dacb0 | Rows | 32 | 39 |
| 0x57e1d60 | Timeout | 248 | 272 |
| 0x4dfd240 | Block, alternate placement | 36 | 44 |
| 0x4df7f70 | Parent | 617 | 659 |
| 0x4dfac10 | optional Qc | 180 | 187 |
| 0x4dee0c0 | Rows | 32 | 39 |

## Implementation and comparison

Both Parent symbols have the same mangled name. Unit 2 calls Timeout
while unit 3 inlines its work. Unit 2 emits the only Block symbol and
its local reference selects the short Parent. For 0x4dfd240 the replay
explicitly binds that symbol's +40 PLT32 to unit 3's long Parent instead.
This demonstrates a compatible placement only. The linked library does
not contain both Block instances. Both parent destinations are checked
through their entire functions, including the separate optional Qc and
Rows references. Swapping either parent fails displacement equality.

Test results: Two builds produced identical comparisons. Changed opcode,
each changed relocation and a changed landing pad failed equality.
The prerequisite release suite passed nine tests. Initial make doctor
and make verify passed. Initial make catalogue-check reported stale
research/catalogue/byte-coverage.json. Shared catalogues were untouched.

## Results and limitations

Of eleven complete cleanup candidates zero are raw equal, nine agree
after placement (1782/1914 raw, including the conditional Block), two
remain unmatched. At 0x51dda90 dying_next agrees on 145/938 raw bytes
and at 0x524e570 tree drop agrees on 811/849. Respectively 766 and 14
differences lie outside the source relocation fields. Those targets
are observed call destinations only. No proof of full payload types,
caller identity, native linking, exception execution or whole ELF.
Associate the two existing twin records with these RPC call sites,
retaining the alternate placement caveat. No new registration bytes or
gate. Next isolate why the tree iterator code generation differs.
