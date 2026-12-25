# RE-002 #11387 #3929 · Tokio task release for eth_estimateGas

Foundation allocation, dependency vendored-crates, Linux x86-64 node #115.
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base f1027c6834. MIT probe using the estimate capture and smaller error control from
[task-stages](../RE-011-i3922-task-stages), with Send trait objects.
The main result layout comes from [task-release](../RE-011-i3922-task-release/output.rs).
Tokio and jemalloc retain their respective licenses. Can one specialization
of the public blocking API reproduce both the outstanding cell and the
three callbacks that directly release it, plus the stage and result reader?

## Evidence

The [factory](../RE-011-i3922-simulation-spawn) and
[release](../RE-011-i3922-task-release) packets at 7b6fa22fdf identify
the estimate task at table 0x644a1e0. The former already compares the
cell as a witness using a Vec output. Its abort and shutdown functions
measure 58 and 5 bytes. Here a single estimate job returning a modeled
Result gives the following full FDEs in one build. All addresses are
ELF VAs with exclusive ends. [records.json](records.json) includes the
original hashes, differences, references, slot contents, CFA, LSDA and
controls. [bodies.bin](bodies.bin) holds unplaced compiler bodies in row order.

| Function | Interval | Raw | Fixed | LSDA bytes |
| --- | --- | ---: | ---: | ---: |
| Cell drop | 0x2a940a0..0x2a94171 | 173/209 | 169/169 | 52 |
| Deallocate | 0x2b2d170..0x2b2d1b4 | 52/68 | 52/52 | 12 |
| Drop abort handle | 0x2b17cb0..0x2b17d30 | 100/128 | 100/100 | 12 |
| Shutdown | 0x2b2e1e0..0x2b2e2a8 | 169/200 | 164/164 | 20 |
| Read output | 0x2b15a80..0x2b15c67 | 439/487 | 439/439 | 52 |
| Stage drop | 0x2ac9380..0x2ac9456 | 190/214 | 190/190 | 16 |

The calls at 0x2b2d177, 0x2b17cda and 0x2b2e252 reach 0x2a940a0.
The factory calls it at 0x2b3ab79. The compiler shim's relocation at
+378 selects the seven-slot task table. Its final three words are
656, 32 and 48. Slots +16, +40 and +48 refer to the three callbacks.
The latter two share the assertion at 0x94cff5 and Location at 0x64c5f20.
After source path remapping the complete 69-byte state.rs path at
0x4495a1 and line 502 column 9 agree. The cell has two references to
0x2ac9380 and an unwind call to 0x2ab8fe0. The optional waker dispatch
remains indirect. Slot +24 reads the result and reaches this same stage
at field +469. Its panic metadata gives core.rs line 427 column 22 at
0x644a460. At 0x2ac93ec pcmpeqb reads 16 bytes at 0x452990. The
compiler constant section contains two copies of the (2,0) pair.
Only the addressed element is compared. The stage refers to the captured
work at 0x2ac5c70 and the error payload at 0x2ab9db0.

## Implementation and comparison

The old inline window node115-i3929-hse-2a940a0 had 157/209 raw and
153/169 fixed bytes. Its prior candidate is retained. Only this row is
replaced. Gain 16 raw bytes and one qualified window, zero raw-equal
functions added. The five supporting windows were registered previously. The cell
also equals the compiler model at tasks.bin+216 and the unplaced
eth_call cell at 0x2a98dc0. No additional compiler body is claimed for
that twin. The distinct stage destinations at +37 and +120 survive
the reference checks even though ordinary masked equality accepts
either specialization. Each crossed field fails target-informed placement.

Only actual four-byte PC32, PLT32 and GOTPCREL fields with addend -4
are excluded from fixed bytes. The checker resolves local symbols, GOT
targets, panic metadata and the resume PLT slot. A short frame, changed
first opcode and missing field fail. Adding two u64 words to the context
in the smaller result control preserves the 209-byte extent but changes
seven fixed bytes. Three codegen units there retain the cell bytes and
shorten the abort handler to 58 bytes. The smaller Result<u64, Api>
with cold threshold 45 gives stage 281 and reader 423. With the larger
Result<u128, Api>, cold threshold 63 and memory access cost 6, changing
only the inline threshold from default to 400 moves the cell from 256
to 209, stage 54 to 214, reader 344 to 487 and shutdown 317 to 200.

## Reproduce

Linux x86-64, rustc 1.95.0 (59807616e), Python 3.12.3, pyelftools 0.33,
Capstone 5.0.7 and binutils 2.42. Run from the repository root in fresh
directories with the locked dependencies cached. Only the optional first
two fetches need network access. Static only. No linked probe or captured
executable runs.

```sh
set -e
p=research/work-items/RE-002-tokio-estimate-cell
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-001-node115-foundation-blocking/Cargo.toml
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-011-i3922-permit-wait/harness/Cargo.toml
for dir in work/estimate-a work/estimate-b; do bash "$p/build.sh" "$dir"; done
python3 -B "$p/cell.py" work/estimate-a work/estimate-b >work/estimate.log
cmp "$p/offline.log" work/estimate.log
python3 -B "$p/register.py"
objdump -d -Mintel --start-address=0x2a940a0 --stop-address=0x2a94171 artifacts/node/115/hl-node
```

Tokio 1.53.1 with full and parking_lot, tikv-jemallocator 0.6.0.
The Cargo.lock SHA-256 values in fetch order are
`0d93dc24e13c3e08c68a49538b361d5c0f0cdb4c9bc9ff3e851b78108c03712e`
and `3fbd54cd3efa5593320cf9cb49f086c3dce9d04c4e502ee791e5c7a7058c2de9`.
[build.sh](build.sh) uses ThinLTO, -O, overflow checks, v0 mangling,
one probe codegen unit and the three LLVM settings above. Use cell.py
--write to regenerate the two outputs, register.py --apply for the
in-place replacement and make catalogue to regenerate coverage.

## Results and limitations

[Offline replay](offline.log) agrees across two builds. This supports
Tokio 1.53.1 compatibility. The version, feature set and compiler
settings are not uniquely determined. Original nested types and worker
behavior remain unknown. The shim is 952/732 bytes, cancel
492/543, complete 868/904, poll 1840/2534, join release 638/674,
work 372/480 and error 316/388. Equal helper lengths alone receive
no credit. Full transitive helpers, dynamic dispatch, linked placement
and whole ELF remain open. No gate change. Next compare the nested
error destructor with the 388-byte Inner model at 0x29ef330 in [RE-012-info-error-cleanup-115](../RE-012-info-error-cleanup-115), the registered source for the 0x2ab9db0 twin.
