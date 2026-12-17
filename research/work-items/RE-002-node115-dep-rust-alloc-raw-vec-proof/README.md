# RE-002 #3929 • RawVec growth in node #115

Linux x86-64, ELF SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `b7afab26968638c5f50e58fd5f8796fe725a398a`. Scope is this packet only.
All addresses are image VAs and offsets are zero-based.

## Observations and candidate for integration

* Replace the comparison for `node115-revm-w18-144dcf0` only if the coordinator
  accepts this source placement. The previous 88-byte grow_one comparison
  had one residual byte at +42. The new object has 83 equal bytes before
  placement. Its PLT32 at +42 calls the local finish_grow section, now bound
  to 0x144dd50. The call at 0x144dd19 therefore has displacement 0x32.
  GOTPCREL at +84 addresses 0x64df498, whose RELATIVE addend is 0x141e264
  (handle_error). This yields **88/88** with no mask. No new extent or
  first-party credit. The callee is a separate comparison.
* At 0x144dd50 the retained `RE-002-i3929-harness-same-extent-wave2`
  object differs at +14 and +18 outside its two relocations. Its shifts
  are 4 and 60. The node and this build use 6 and 58. The first produces
  the byte count for 64-byte elements and the second detects lost high
  bits. The unsigned bound is 0x7ffffffffffffff8. A count of 2^57
  fails the bound and 2^58 also triggers the high-bit test.
* The 134-byte build has 119 raw equal bytes. GOTPCREL +71 and +99
  resolve through 0x64df588 and 0x64df480 to 0x635a7a0 (_rjem_realloc)
  and 0x6355830 (_rjem_malloc). All four object relocations use signed
  disp32 with addend -4. The verifier checks ELF RELATIVE entries and
  rehashes all three external destinations against the raw-equal catalogue
  records identified in offline.log. It does not independently rebuild
  those destinations.
* After placement **127/134** agree. Offsets 38–42 and 44–45 differ.
  The node ORs CL with AL then loads 1 into R15D. The compiler emits the
  reverse order. MOV preserves flags, the registers are disjoint and the
  following JE consumes OR's flags in both. The decoded instruction check
  isolates this pair separately. No bytes are masked or reordered for
  credit. Keep `node115-i3929-hse2-144dd50` unqualified. The old object
  was numerically closer but had different capacity arithmetic.
* GNU readelf 2.42 confirms both FDE extents from work/index/node-115-fde.tsv.
  Capstone checks whole-body decoding and local jump boundaries. The caller
  doubles capacity with minimum four, passes the result in RCX and tests
  the returned tag. Tag 1 leads to the error slot. Success updates pointer
  and capacity. In the callee zero old capacity selects malloc. A null
  return writes alignment 8 and size, whereas overflow writes zero at +8
  without initializing +16.

## Provenance and limits

The build-provenance commit path agrees with .rodata, local rustc and the
version in .comment. The vendor inventory reports the same compiler and
LLD, with no separate raw_vec source pin in its vendor/fork paths.
This probe uses the public Rust 1.95.0 sysroot (MIT OR Apache-2.0),
not a vendor crate named raw-vec. The local rust-src file hash in the log
pins the inspected source. Cargo uses the installed sysroot generics.
Cargo.lock pins the probe including tikv-jemallocator 0.6.0 and
tikv-jemalloc-sys 0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7.
The MIT harness exposes push and extend to instantiate growth. Exploratory
push-only builds with an allocator shim split out grow_amortized and
produced a 38-byte caller. Changing CPU or scheduling in exploratory
shim builds did not establish an exact pair. Only the public allocator
build below supplies comparison bytes.

The array type [u64; 8] is a layout witness. Concrete node type, owning
crate, private patches, exact Cargo graph, codegen units and release flags
remain unknown. This does not establish a local fork or exclude one.
There is no runtime, whole-program, coverage or milestone claim.

## Evidence

Change types: non-ui

Test results: make doctor and make verify passed on the base. For the
packet use Python 3, pyelftools, Capstone 5.0.7, binutils, rustc +1.95.0
with rust-src and cached Cargo.lock inputs. From repository root run

```sh
p=research/work-items/RE-002-node115-dep-rust-alloc-raw-vec-proof
python3 "$p/verify.py" >work/raw-replay.log
diff -u "$p/offline.log" work/raw-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: offline.log retains both unplaced object bodies, target
bytes, relocation destinations, branch edges and difference lists.
verify.py invokes cargo +1.95.0 rustc --offline --locked --release -j2
with ThinLTO and saved objects in work/rbuild. Use a fresh work/rbuild
on first replay. In-memory flips at +14 and +71 must each fail the
instruction comparison independently of the ELF hash. No target execution.
