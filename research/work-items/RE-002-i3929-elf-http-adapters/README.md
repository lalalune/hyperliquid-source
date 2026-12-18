# RE-002 #3929 · HTTP dependency adapters and their RELRO tables

RR04 ELF integration, foundation dependencies. Linux x86-64 node #115
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference d792836b8e. Can compiled references and methods together
distinguish the tables, including the formatter that loads itself?

## Observations

The [data partition](../RE-002-node115-data-objects/objects.tsv.xz)
supplies sizes and candidate VAs. Take Rust vtables with zero compared
bytes in that snapshot and exclude seven prior leads listed in check.py.
Of 5,407 candidates, 41 have a compiler witness for the entire object,
an incoming reference and all non-null slots. The 41 tables account for
1,336 equal file bytes, including 376 zero bytes in 47 RELATIVE slots
and 960 other bytes. There are 70 distinct LEA sites in 39 complete
caller FDEs and 42 distinct method FDEs. Three methods also act as
callers. All 78 extents were already registered. No duplicate credit,
data registration, audit edits or gate change. Other studies can overlap
these snapshot counts.

Each compiler PC32 relocation must reference the object at offset zero
and correspond to a decoded RIP-relative LEA into .data.rel.ro.
The object and target must agree on every byte, including size and
alignment, and on the exact set of slot offsets. Each R_X86_64_64
reference with zero addend must resolve to a compiled method matching
the whole FDE at the target R_X86_64_RELATIVE addend. Symbol resolution
uses a local section start or one external definition in the same link.
Only after checking the referenced code do we use the observed addresses
in byte_progress.compare_data. This does not predict linker placement.

All code comparisons require equal extent and equality outside four-byte
PC32, PLT32 and GOTPCREL fields from the compiler. The checker verifies
instruction operand offsets in the logged caller and method comparisons.
All 47 method frames agree. Two uses of 0x5bad490 have a padding
difference in the unwind comparison. All remaining caller frames agree.
A flipped first opcode, truncation, a changed size bit, a missing slot,
a shifted addend and substitution of write_char for write_fmt are
negative controls.

From the 47 methods, 57 references reach matching compiled helpers.
Five further calls through 0x64df4a0 reach 0x635de30. Its 165 bytes
agree with the independently [linked jemalloc packet](../RE-002-node115-jemalloc-source-link/)
for _rjem_sdallocx. Six GLOB_DAT references resolve by dynamic name to
write, __errno_location and OPENSSL_init_ssl. Three PLT references go
via 0x63f0a50 and JUMP_SLOT 0x64ee178 to _Unwind_Resume. This checks
import binding only. The 145 other references include the self-reference
below and switch and literal data. No general closure claim for their
contents, further helpers or caller relocations.

## Identifying evidence

* The 48 bytes at 0x6432fd0 describe size 16, alignment 8. The drop at
  0x25fa560 names std::io::default_write_fmt::Adapter for Unix Stderr.
  Offsets 24, 32 and 40 select write_str at 0x25ffb10, write_char at
  0x25f7ba0 and write_fmt at 0x25f7d60. The last loads 0x6432fd0 at
  0x25f7d66, then reaches core::fmt::write via 0x64df6f0. The source
  points back to the same compiler section. The other use is 0x22f30e8.
  This supports the adapter interpretation even though the earlier
  19-byte registry witness for 0x25f7d60 was String::write_fmt.
  The body alone cannot identify the concrete writer.
* Four OpenSSL users load 0x64bd1d0. They format X509VerifyResult,
  build an SslConnector or retrieve Error. The two 43-byte methods at
  0x5baeca0 and 0x5baec70 have identical unlinked bytes. Both reference
  OPENSSL_init_ssl via 0x64ec0e8, 0x64bd1f8 and unwrap_failed at
  0x1680c10. The compiler slots indicate FnOnce shim and Once closure
  order. Their instruction templates alone cannot distinguish them.
* The SSL error tables 0x63f9440, 0x6496098 and 0x64c74b0 each admit
  two candidates with matching caller and method bytes outside fields.
  Prefer fewer mismatches among resolved method callees. At fields
  +166 and +279 the first needs a 518-byte helper at 0x14c2660.
  The others need 516 bytes at 0x475b530 and 0x5d00b60 respectively.
  The log retains both failures per rejected candidate. Equal scores
  are left to deterministic object order and imply no uniqueness.

## ExtraInner and Any

0x645cf00 and 0x645cf28 have prior coverage and are outside the 41.
Both 40-byte objects reproduce with five total methods, each matching
only one target FDE and its unwind record. Their +32 setters call
0x2e88330 at 0x2e8d50c and 0x2e8eac3. Within this pair, ExtraEnvelope::set
[0x2e8d500,0x2e8d516) is a new vendored-crates window. Its 22 bytes
match 18 raw and 18 of 18 outside PLT32 +13. The call resolves to the
compiled http::Extensions::insert, whose hashbrown insert, boxed Any
cleanup and RawTable drop also match outside fields. The first helper
has an unwind padding difference.

The LEA at 0x2e883ad passes table 0x645b940 for a 32-byte value
aligned to four. Its +24 method at 0x2e86c10 returns a TypeId.
The insert path calls the returned object's +24 slot at 0x2e883d7.
The comparison at +179, key at +116 and type_id at +6 reference the
same address 0x453d40. The compiled ExtraChain drop names Hyper
HttpInfo, which is a candidate for the erased type. The 16 bytes at
that address differ from the probe at all three uses, as recorded in
the TypeId rows. Concrete type identity stays open. No literal credit.
Can the target crate identity be recovered from other matching TypeIds?

## DNS dispatch

The 743-byte spawn_blocking FDE at 0x2e8e7b0 references 0x645d048
via PC32 +185. This is a separate 80-byte Tokio task table with zero
compared bytes in the snapshot. All 80 bytes agree, including 56
bytes of RELATIVE slots followed by the three words 104, 32, 48.
Changing the tail words fails. All seven methods, in order poll,
schedule, dealloc, try_read_output, drop_join_handle_slow,
drop_abort_handle and shutdown, agree outside the compiler PC-relative
fields with equal frames. The deallocation helper's symbol names a
BlockingTask for Hyper GaiResolver. This supports the DNS attribution.

One additional window is the five-byte dealloc FDE
[0x2e8e430,0x2e8e435) in slot +16. It has one raw equal byte before
placement. The PLT32 +1 relocation references the same compiled drop as
poll +413, which independently gives 0x2e8d720. Using that address and
the compiler addend -4 predicts all five bytes with no masks. A shift
by eight fails. The 264-byte drop agrees outside fields with equal
unwind. No other task code receives credit.

The task and next rows retain each method's offsets and downstream
references. Of 72 non-TLS edges, 37 reach matching Rust code and
four reach the same native sdallocx. The other 31 remain separate.
For these comparisons the TPOFF32 panic count uses -0x460 and the
compiler addend, as in the [handle study](../RE-002-node115-tokio-h2-task-handles-link/).
Core::poll and set_stage at 0x2e913f0 and 0x2e91590 need GOTTPOFF
relaxation from an R12 load to an immediate. As in the
[clock study](../RE-002-node115-tokio-core-clock-dns-link/), two other
operands at 0x14e1e90 +23 and 0x1606fd0 +36 independently supply
-0x1130. The checker reconstructs those TLS instructions before
comparison. Only PC32, PLT32 and GOTPCREL remain masked. The task
table is separate from the 41 Rust trait tables above.

## Reproduce

Use Linux x86-64, Python 3.12.3, Capstone 5.0.7 and rustc/Cargo 1.95.0.
The [Location build](../RE-002-i3929-elf-http-locations/build.sh)
uses the same two locked, cached Hyper probes with saved ThinLTO
release objects and overflow checks. Only ELF probe codegen objects
in the two release/deps trees are scanned. No target or probe execution.
Run from the repository root with fresh build directories.

~~~sh
set -eu
p=research/work-items/RE-002-i3929-elf-http-adapters
for d in i25C i25D; do
  bash research/work-items/RE-002-i3929-elf-http-locations/build.sh "$d"
  python3 -B "$p/check.py" --check "work/$d" >"work/$d.adapters"
  cmp "$p/offline.log" "work/$d.adapters"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
python3 -B -m pytest -q tests/test_node115_data_objects.py tests/test_rr04_data_and_executable_integration_115.py
make verify catalogue-check
~~~

Both builds gave identical reports, records and setter and dealloc bytes.
The --record mode generates records.json and bodies.bin. The --register
mode uses upsert_windows for dep-vendored-crates-06. In offline.log
use gives table and instruction VAs, raw instruction, decimal field offset
and symbol. Code gives FDE start, exclusive end, FDE address, unwind
result, object, section, source and target SHA-256, raw agreement and
offset/kind/addend masks. Table gives raw storage and section. Slot
gives offset, resolved VA and source symbol. Edge gives field offset,
referenced address, resolved address, verdict and symbol. Totals stop
before the two previously covered ExtraInner tables and the helper and DNS checks.
