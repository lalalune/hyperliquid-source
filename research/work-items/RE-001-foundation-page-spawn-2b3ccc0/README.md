# RE-001 #3906 · Blocking page spawn, reader, shutdown and stage update

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 25c55fd3c2 and the [blocking task build](../RE-001-foundation-shell-spawn-2b3c9d0/).
Foundation allocation for Tokio 1.53.1 and rust-core dependencies. No change
to ownership of the EVM KVS operation or to any gate.

## Handoff and layout

Which output layout explains the compare in 0x2b15920? Follow the
[page caller](../RE-012-node115-gossip-evm-pages/) at 0x2ae27c0.
The instruction at 0x2ae2c25 references the 19 bytes at 0x605be2
naming write_evm_kvs_batch. The caller passes the location 0x6447158
(base/src/lu.rs line 116 column 5), calls 0x2b3ccc0 at 0x2ae2c7e
and stores RAX at RBX +0xd8. It takes that field's address and calls
JoinHandle::poll 0x2e4b110 at 0x2ae2ca4. The poll initializes the tag
at RSP +0x10 to 0x46. At 0x2e4b1aa it dispatches through slot +24
of the table loaded from +16, then checks for the same tag. The caller
also checks for 0x46. See [page admission](../RE-001-node115-evm-kvs-page-admission/).

The spawn relocation selects 0x6449650. Seven relative entries match
the object roles, followed by offsets 136, 32 and 48. The fourth
entry targets 0x2b15920. The object's corresponding raw method is a
five-byte jump to Harness::try_read_output. Compare the latter to
the entire target reader. No credit for the jump.

Cleanup 0x2aac2e0 checks 0x45 and 0x44 and advances by 32 bytes
on the row path. The [drop analysis](../RE-012-node115-node-runtime-drop-glue-p01/)
and these tags suggest a page of pairs, a join failure and a pending
state. [page.rs](page.rs) probes a 72-byte Result using a vector of
two boxed slices per row and a 68-variant diagnostic. A possible
resume key and shared owner occupy 24 capture bytes. The error
variants and names are layout probes. The read operation, concrete
types and application semantics remain unknown.

## Compiled comparisons

| Exclusive VA range | FDE | LSDA | Raw | Equal outside fields | LSDA bytes |
|---|---|---|---|---|---|
| 0x2b3ccc0..0x2b3cf95 | 0x1182ab4 | 0x26601c | 641/725 | 641/641 | 80 |
| 0x2b15920..0x2b15a75 | 0x117dcb8 | 0x261e80 | 305/341 | 305/305 | 44 |
| 0x2b2eae0..0x2b2ec1a | 0x1180fcc | 0x2644b4 | 264/314 | 258/258 | 32 |
| 0x2b30ad0..0x2b30c88 | 0x1181758 | 0x264800 | 389/440 | 389/389 | 40 |
| 0x2ab1fe0..0x2ab204a | 0xd7cc38 | none | 94/106 | 94/94 | 0 |

Two builds per profile agree. The five distinct FDEs have 1,693 of
1,926 raw bytes equal. All 1,687 bytes outside 59 four-byte fields
and three TLS opcode bytes agree. [census.json](census.json) records
each field, addend, symbol and destination. The replay checks CIE,
FDE and all 196 LSDA bytes with address fields for personality,
CIE reference, PC and LSDA handled separately.

## Shutdown path and controls

In the single-unit build all seven slot symbols agree with the
four-unit table after removing LLVM's unlikely. prefix on schedule.
The last slot at 0x6449680 names raw::shutdown. At 0x2b2eb02 the
locked compare-and-exchange sets bit 5 and conditionally bit 0 if
both low bits were clear. On the acquired path, 0x2b2eb4c passes
tag 2 to Core::set_stage, then 0x2b2eb7b passes tag 1 with the
output tag 0x45. Both relocations select the very same local symbol
at 0x2b30ad0. The next call at 0x2b2eb83 reaches Harness::complete
at 0x2b348a0. The other path decrements the reference count by
one unit of 64. The zero-count diagnostic agrees through state.rs
line 502 column 9. Panic cleanup uses TPOFF32 fields at +296 and
+304 with addends 0 and 8 relative to -0x460. At set_stage +24
the GOTTPOFF load becomes an immediate -0x1130 for Tokio CONTEXT.
The comparator checks the instruction rewrite as well as the offset.

The single-unit complete (666 bytes), Cell (274) and Stage (106)
agree outside fields. Their shared edges select the same local
set_stage, Cell and Result symbols. The Result cleanup remains
152 versus 291 bytes. The four-unit comparison gives 448 versus
291 for Result and 209 versus 274 for Cell, while the 54-byte
capture cleanup and 106-byte Stage agree outside fields. These already registered helpers receive no new
credit.

The single-unit Cell relocation at +185 selects the previously open
CoreStage cleanup 0x2ab1fe0. Its tag-1 branch at 0x2ab1fe9 jumps
to the final block and tail-calls the same Result cleanup via +102.
The tag-0 path checks the optional shared pointer and slice, frees
the slice when nonempty and decrements the shared count. This is a
distinct symbol and code order from Stage 0x2ab1c00, whose Result
edge is at +27. The two 106-byte bodies differ before placement.
The new rust-core row checks its own full extent, the 24-byte zR CIE
at 0xca6ed8 and the 64-byte FDE except for its CIE reference and PC,
both decoded separately. There is no LSDA.

The opaque worker, poll, dynamic waker, deeper dependencies
and linked ELF remain open. Next resolve the error cleanup paths
at 0x2aac2e0.

At inline threshold 160 shutdown tail-jumps at +173 instead of
calling complete at +163. Its 313-byte body fails the extent check.
Reducing the diagnostic to 67 variants preserves the spawn bytes
and reader length. The reader differs only at +161, comparing against
69 instead of 70. Every single low-bit change, a shifted window and
short and long bodies fail the combined check. Redirects to another
task table, Cell, Stage, completion, stage update or capture cleanup pass masking and fail
destination checks. See [offline.log](offline.log).

## Registration

Main registered 0x2b3ccc0 (node115-vc13-spawnblk-2b3ccc0) and 0x2ab1fe0
(node115-p01-glue-2ab1fe0) before this packet landed. The packet keeps its
own comparison of both but registers only 0x2b15920, 0x2b2eae0 and
0x2b30ad0.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33,
binutils 2.42 and rustc 1.95.0 (59807616e, LLVM 22.1.2). The shell task
build supplies the locked offline inputs. Four codegen units, opt-level
3, overflow checks, blocking rlib inline threshold 240 and ThinLTO
driver for spawn and reader. For shutdown and set_stage, including CoreStage, the same
source uses one unit and threshold 180. These are reproducible build
settings. The original compiler flags remain unknown. Static only.

```sh
p=research/work-items/RE-001-foundation-page-spawn-2b3ccc0
m=research/work-items/RE-001-foundation-shell-spawn-2b3c9d0
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in "$PWD"/work/page-{A,B}; do
    bash "$m/build.sh" "$d"
    bash "$m/result.sh" "$d"
    bash "$p/build.sh" "$d"
done
bash "$p/build.sh" "$PWD/work/page-B" --short
python3 "$p/compare.py" work/page-{A,B}/pages --short work/page-B/short >work/page.log
cmp "$p/offline.log" work/page.log
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
objdump -d -Mintel --start-address=0x2b3ccc0 --stop-address=0x2b3cf95 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2b15920 --stop-address=0x2b15a75 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2b2eae0 --stop-address=0x2b2ec1a artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2ab1fe0 --stop-address=0x2ab204a artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2b30ad0 --stop-address=0x2b30c88 artifacts/node/115/hl-node
```

Use --write on compare.py to regenerate bodies.bin and census.json.
