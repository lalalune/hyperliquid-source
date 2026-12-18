# RE-010 #3920 · Allocation failures reachable from DEX cap updates

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
DEX registry, shared dependencies only. Reference [dex-panic](../RE-010-dex-panic/)
Git tree `e4a3051b017a63e6ae813a08042a0009032b8980`. Does the same Rust link
that reproduces the guard, cap writer and lower removal also explain
the String growth, map failure paths and default allocation error hook?
All addresses are ELF virtual addresses with exclusive ends.

## Reproduce

Use Python 3.12, pyelftools 0.33 and the populated offline caches in
the parent packet. Rust 1.95.0 (59807616e1fa2540724bfbac14d7976d7e4a3860)
supplies the licensed MIT or Apache-2.0 sysroot. This probes the shipped
rlibs, without rebuilding std from source. From the repository root run

~~~sh
p=research/work-items/RE-010-dex-reserve
export CARGO_BUILD_JOBS=5 CARGO_NET_OFFLINE=true
python3 -Bu "$p/compare.py" work/d9 >work/dex-reserve.log
cmp "$p/offline.log" work/dex-reserve.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
~~~

[compare.py](compare.py) rebuilds the lower configuration in two temporary
directories. It calls the parent build and comparison directly. The
driver uses Rust 2024, opt-level 3, checked overflow, ThinLTO, seven CGUs,
import-instr-limit 70 and save-temps. The three-CGU big and tables
rlibs and 16-CGU support build retain the same source hashes. Both
comparisons require the entire lower caller result, including negatives,
to agree with the parent. No node, visor or linked probe is executed.

## Evidence

[records.json](records.json) gives each caller VA, decimal displacement
offset, destination, referent and symbol in roots. The two direct calls
at 0x5ca91b0+118 and 0x5ca92d0+95 (decimal offsets) lead from the
formatted panic writer to 0x5c7f850. The remaining references use GOT
slots with RELATIVE records. Ten at 0x64df490 select 0x141e251, six
at 0x64df498 select 0x141e264 and five at 0x64df830 select 0x1680c10.
They include the paired map callees at 0x1c73210 and 0x4c39ea0.
The Option failure leads to 0x1680e60 then panic_fmt. These are
static dependencies. Individual failures need not occur for valid input.

To inspect the threshold and hook branches with GNU objdump use

~~~sh
for pair in '5c7f850 5c7f8d2' '5c8b9f0 5c8babe' '5c81140 5c8116c' '5c9ad9a 5c9aeff'
do
    set -- $pair
    objdump -d -Mintel --start-address=0x$1 --stop-address=0x$2 artifacts/node/115/hl-node
done
~~~

* At 0x5c7f85b carry in length plus additional branches to 0x5c7f8bc
  with EDI cleared before error dispatch. The selected count is the
  unsigned maximum of the sum, twice the stored capacity and a floor
  of eight if R9 is one, four otherwise. The width and alignment
  arrive in R8 and RCX and move to R9 and R8. The direct call at
  0x5c7f89d enters 0x5c8b9f0. Tag one bypasses the descriptor stores.
* The unsigned multiply at 0x5c8ba07 and strict above test at
  0x5c8ba20 reject overflow or a byte size greater than 2^63 minus
  alignment. Equality passes. The rejection writes zero at +8 and
  leaves +16 untouched. Null from an allocator writes alignment and
  size at +8/+16. The zero and nonzero first words select capacity
  overflow at 0x141e280 and allocation failure at 0x141e251 through
  0x141e264. The overflow Location is raw_vec/mod.rs line 28 column 5.
  Compare the [other growth implementation](../RE-001-node115-reserve-growth/).
* Allocation failure reaches 0x5c827a0, 0x5c9af00, 0x5c78370 and
  0x5c81140. The latter reads the hook through 0x64ec698. Only a zero
  word at 0x64fffb8 selects 0x5c9ad9a via 0x64ec6a0. A returning hook
  leads to abort through 0x5c9b050 and 0x5c9fd70. This extends the
  [dispatch comparison](../RE-002-node115-std-oom-source/).
* At 0x5c9ada7 the default hook exchanges one with the byte at
  0x650005a. A nonzero old value selects 0x4443c8 and skips backtrace
  handling. Zero selects 0x430e1e and the style dispatch. The four
  signed words relative to 0x948708 select 0x5c9ae44, 0x5c9ae78,
  0x5c9aeac and 0x5c9aecd. The first two pass flags zero and one.
  The third writes the hint at 0x949141. The fourth goes straight to
  lock cleanup. Normal and exceptional cleanup call 0x5c74d60.
* The matching 99-byte lock at 0x5c9d130 uses the same 0x6500080
  storage as that cleanup. Its PC32 fields at decimal offsets 44 and
  86 have addend zero, referencing the field four bytes into the lock.
  Both are placed against the base symbol. This links the
  [isolated lock result](../RE-002-node115-std-backtrace-source/)
  to this allocation hook. The contended call stops at 0x5c843b0.
* Stderr write_fmt at 0x5cad560 uses the 16-byte, align-eight adapter
  table at 0x64c2ec0. Four absolute object relocations agree with
  RELATIVE addends for drop 0x5c742f0 and methods 0x5ca5c70,
  0x5cad190 and 0x5cad230. The destructor symbol names a Cursor
  adapter. The slot establishes code sharing, without proving a unique
  Rust source type. Result and error drops use 0x5c731f0 and 0x5c74b90.
  The record at 0x64c39a8 carries the write failure message and tag 23.
  Its trailing words are not a source line and column.

## Implementation and comparison

The [log](offline.log) reports length, raw equal bytes and field count
for each complete object section compared to an actual FDE. Records
retain unplaced bytes, target hashes and decoded fields. In the import-70 lower link, of 24 distinct
addresses, 23 give 1,609/1,905 raw and 1,541/1,541 outside 91 four-byte
PC32, PLT32 or GOTPCREL fields. Addends are −4 except for the two lock
references above. All 23 qualify only
after relocation. No raw-equal bodies in this traversal.
The 23 root references and repeated builds add no further bodies.

Placement is conditional on observed target destinations. Each field is
checked through its referenced data, callee or named boundary. Changed
opcodes fail the masked comparison. Omitting each field fails, while
redirecting it passes the mask and fails fixed placement. Each changed
switch displacement or writer slot fails its own data check. The inherited
unwind check compares CIE, FDE and CFI with up to four terminal padding
bytes and requires exact LSDA bytes for 0x5c9ad9a, 0x5c74b90, 0x5cad560
and 0x5ca5c70. It does not test runtime unwinding.

The remaining style lookup at 0x5c9af30..0x5c9b02c fails both import-70 builds.
The lower link emits 297 bytes against 252 in the target. Its
+103 field (decimal) calls CStr::from_bytes_with_nul before the
getenv closure at +143. The target prepares RDX at 0x5c9af89
and calls 0x5c81950 directly at 0x5c9af90. The negative record
retains the complete object body and source fields. No truncation,
aligned byte count, callee or unwind equivalence claimed for it.

## Alternate style and environment build

[style.py](style.py) also compares the initial cap-tree error driver
built by error.build. This has 16 CGUs, Rust 2024, ThinLTO, opt-level
3 and checked overflow with the compiler default import limit. The
control has the right 252 bytes of extent at 0x5c9af30 but disagrees
at offset 91 outside the five fields. Its LEA selects RSI (b5), where
the target selects RDX (95). The Unix environment reader at 0x5c81950
also differs in extent, 306 bytes against 303.

The alternate driver changes only main, retaining the address of
std::env::var_os::<&str> via black_box. It never reads the environment.
This reproduces the style query (235/252 raw, 232/232 outside five
fields) and its direct getenv closure (249/303 raw, 231/231 outside
18 fields). The caller's PLT32 at +97 names the same object symbol.
The register change depends on code generation in this probe. The original set of environment readers remains unknown.

The two PC32 references to the style byte name SHOULD_CAPTURE at
0x64fffc0. The reader uses ENV_LOCK at 0x64ffff0, with addend +4
at +54 for the byte eight past the base. All other addends are −4.
The reader LSDA also matches. Its three imports are getenv, strlen
and memcpy. The [independent reader comparison](../RE-001-node115-utils-two-word-fastpath/environment-lock/)
already measures this dependency. Its use here checks the style edge.
The same corruption controls apply to the two alternate matches.

Across these initial builds, counting each successful address once yields 25
qualified bodies, 2,093/2,460 raw and 2,004/2,004 outside 114 fields.
The lower build still fails the style query. The separate comparison
does not reproduce all 25 together.

## Joining the caller and allocation comparisons

Two additional links per round retain the same var_os pointer and raise
the ThinLTO import limit to 85. They reuse the three rlibs from the
lower build. The method and explicit-match sources in dex-panic differ
only in their borrow of the update iterator before this pointer is
added. Each driver now qualifies all 25 shared bodies together with
its 63 previously matching caller and dependency placements. In
particular the default hook GOT reference at 0x64ec928 selects the
style symbol whose +97 operand reaches the reader. Each body and all
114 operand locations, addends, kinds and destinations agree with the
separate successful comparisons above.

In records.json, joint.lower and joint.upper include all 23 incoming
references per link. The upper build replaces the unwrap_failed edge
at 0x26dfa40+139 with 0x51d6f00+279 through the same slot 0x64df830
(decimal offsets). The other 22 references agree. The full caller
checks run again, including all Display operands, vtable slots, CFI,
LSDA and prior mismatches. To recover their records apply each
[path, value] pair in caller_changes to the corresponding lower or
upper record in dex-panic. The 29 and 31 changed values are object
symbol names, object FDE bytes or the Display bindings digest.
The driver hashes identify the new source inputs. No caller text or
target field changed.

| Selected full FDEs | Count | Raw equal / total | Fields | Outside fields |
|---|---:|---:|---:|---:|
| Lower removal | 88 | 36,615 / 40,794 | 1,092 | 36,426 / 36,426 |
| Upper removal | 88 | 36,623 / 40,797 | 1,092 | 36,429 / 36,429 |
| Union by VA | 96 | 42,788 / 47,315 | 1,183 | 42,583 / 42,583 |

Seven bodies are raw equal and 89 qualify after accounting for
relocations in the union. The two removal bodies still require
different links. Counting repeated addresses once does not establish
that both placements of a single source body coexist in one ELF.
These are reproducing compiler settings. The original environment
readers, import options and CGU boundaries are unknown.

## Results and limitations

The allocator leaves, contended lock and panic counter slow path,
formatting and panic boundaries stop at the listed target FDEs.
The imports write, __errno_location, syscall and abort stop at dynamic
symbols. BSS associations check section bounds and object sizes, without
recovering a symbol table or proving runtime contents. The custom hook,
I/O error payload callbacks, linker layout and complete DEX denominator
remain open. No registration, new first-party coverage or gate change.
The ten union mismatches from dex-panic remain. Next check whether a
direct iterator call can preserve the 834-byte caller while avoiding
the five-byte step adapter at the +0x176 call.
