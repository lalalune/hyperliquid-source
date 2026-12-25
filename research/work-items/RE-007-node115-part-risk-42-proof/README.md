# RE-007 #3916 · part-risk-42 · two-range notional share collection

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested on base `f7af0efa5b74dcab057d07570eaa72276c5af13e` plus this change.
Static ELF reads only. No captured program execution.

## Observations

The catalogue registers the 548-byte share leaf and 369-byte overflow recorder.
RE-007-node115-clearinghouse-ntl-ratio exported the caller and described its
registers. RE-007-node115-part-risk-13-proof traced its output downstream.
The 1,299-byte caller at 0x3db8470 has no registered window here.
The verifier checks actual .eh_frame initial PCs and ranges from the indexed
FDE addresses, complete linear decoding and local direct jump boundaries.
offline.log includes selected instruction bytes and the direct xref at 0x3db8525.

* At 0x3db84b0 the path comparing equal to 2 consumes the pointer pair at
  +8/+16. On equality of the pointers it moves the pair at +24/+32 over it
  and saves the exhausted pair there. It advances by 72 and passes entry+8
  as the item. At 0x3db8510 it skips zero qword at item+16 or nonzero dword
  at item+0 before reading the asset and calling share. A zero result tag
  returns to the scan. The empty exit at 0x3db8542 writes (0,8,0).
* The first hit allocates 128 bytes and stores 32. The copied iterator at
  rsp+64 repeats the range transition at 0x3db8647. The same two tests at
  0x3db8691 precede the inlined oracle access, checked product, zero-total
  branch and scaling. At 0x3db883e the full buffer path calls 0x43bd910.
  Stores at 0x3db885e onward append four words at index times 32.

## Reconstruction and comparison

In src/node115-risk-ntl-share, l1/src/lib.rs adds ShareEntry and collect_ranges.
The two slices model the current and pending ranges. Field names and the
interpretation as a collector are inferred. Both stages reuse share, including
the existing qtys conversion. The recon binary anchors share. All dependencies
are local workspace crates plus the Rust sysroot.

l1/tests/ranges_115.rs checks layout and all ten split points of nine entries.
Rejected entries would index past the single row. The admitted high half of
the first word, negative sizes, duplicate keys, fifth append and final
accumulator distinguish width, order and filtering. Zero total suppresses
output, but a nonzero high size bit still reaches bounds checking first.

The verifier separately rebuilds share and reads its post-ThinLTO ELF section
and RELA entries. The raw match remains 496/548 with 52 differing bytes.
For each field in object order the corresponding inlined operation supplies
an independent destination via RIP-relative addressing in the caller.
The verifier checks loaded constant bytes against object data, target panic
file/line/column via RELATIVE records and helper slots via RELATIVE addends.
It compares S (or slot) + A - P numerically to each signed displacement.
All 492 other bytes compare directly. No code patching. The log abbreviates
anonymous section hashes. Fourteen individual displacement corruptions and a
later-loop branch reversal must fail.

These are peer placements for an existing registration. Source locations
differ from the target and quantity_alert remains a stand-in. No linked
identity, new registerable byte window, or gate change is claimed. The other
iterator path through 0x37c5ba0, allocator and unwind behavior, and full
caller code generation remain open.

## Evidence

Change types: non-ui

Test results: make doctor passed. make verify failed independently on the
existing node115_lu_bintableinit_caller_6sites.py packet digest. Nine focused
Rust tests passed. The prior share comparison rebuilt identically.

Proof of change: replay from the repository root using Python with Capstone
5.0.7 and pyelftools, Linux AMD64 and rustc 1.95.0. The verifier invokes
cargo +1.95.0 build --release --offline --locked --bin recon -q with
-C save-temps -C symbol-mangling-version=v0 and two jobs.

Runtime logs: offline.log contains the comparison and controls. tests.log
contains test output without durations, prior rebuild and baseline failure.

```sh
p=research/work-items/RE-007-node115-part-risk-42-proof
export CARGO_BUILD_JOBS=2 CARGO_NET_OFFLINE=true TMPDIR=$PWD/work
make doctor
make verify
CARGO_TARGET_DIR=$PWD/work/42build cargo +1.95.0 test --manifest-path src/node115-risk-ntl-share/Cargo.toml --release --offline --locked -q -- --test-threads=1
python3 research/work-items/RE-007-node115-risk-ntl-share/verify.py --rebuild
python3 "$p/verify.py" >work/log42
cmp work/log42 "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
