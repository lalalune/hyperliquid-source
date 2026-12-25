# RE-006 #3915 · TWAP finish after secondary removal

Orderbook, Linux x86-64 node #115, ELF VAs, exclusive ends.
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference base `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
Independent Rust, MIT. Static offline analysis only.

## Question and change

Which record word selects a market after a successful secondary take, and
what happens to the live order on a bound failure? At base, the single
std-only unit in src/node115-twap-finish/src/lib.rs used StoredBody and Tracker
for live take, prepare for tag 1 and Prepared::complete for event creation.
The dependent node115-orderbook crate's twap_secondary_take.rs already
returns SecondaryTaken before market validation. Its caller must retain route
and count. The new prepare_secondary resumes there, shares market validation
with live prepare and returns Prepared<88> with either tag-0 builder. The
default remains Prepared<104>. Both sizes use the existing completion logic.
Builder gained two variants, so external exhaustive matches need updating.
The production orderbook caller is outside edit scope. bridge.rs exercises
the handoff using its actual crate and re-export without a circular dependency.

Prior work includes RE-006-twap-finish-115, RE-006-node115-twap-finish-source,
RE-006-i3915-orderbook-rebuild-secondary-take and RE-006-i3915-twap-take.
The catalogue at base reports 779/779 raw equal bytes for each take, zero
differences. No registered interval covers any of the four finish starts.
Seed candidates gave no leads. Checked work/index/node-115-fde.tsv and
independently read .eh_frame. No registry or gate changes.

## Observations

verify.py authenticates the capture, decodes all six extents with Capstone
x86-64 and checks direct jump destinations against instruction starts.
offline.log retains FDE hashes, selected bytes and disassembly. Two straight
line copies are traced by byte origin, treating inactive stack bytes as unknown.

* Takes 0x5a10250 and 0x5a10560 call 0x5a11b80 and 0x5a11970 respectively.
  On secondary byte 8 unequal to 2, the result has 16 zero bytes then the
  entire 88-byte record. The outer success branch leaves a zero inner tag.
* At 0x5a17dd0 and 0x5a18190 the record begins at rsp+0x98. With tag bit
  clear, cmovne leaves rcx at rsp+0xa8. The multiply therefore reads record
  +16. Tag 1 instead selects +0. The high product shifted by 11 is compared
  unsigned to [r12+0x7d0] or [r12+0x1340]. Equality goes to the call/ud2
  block. Below count, the stride is 0x510 and the tag-0 call is 0x5181da0,
  with the original record base in rsi. Tag 1 calls 0x5182b60.
* At 0x5a18550 and 0x5a18840 the record at rsp+0x108 reaches 0x51821b0
  through jne without that bound. Tag 1 goes to 0x5182640.
* For x=10000q+r the decoded multiplier M satisfies 10000M=2^75+432.
  The verifier bounds 432q+rM below 2^75 for every u64 x. Thus the quotient
  is exactly q. The Rust implementation uses ordinary division.

## Evidence

Change types: non-ui

Test results: make doctor and make verify passed at base (39 imports, 15081
packet manifests). From repository root, with work/ present, run:

```sh
p=research/work-items/RE-006-node115-part-orderbook-13-proof
rustfmt +1.95.0 --edition 2024 --check "$p/bridge.rs" src/node115-twap-finish/src/lib.rs
cargo +1.95.0 test -q --locked --offline -j2 --manifest-path src/node115-twap-finish/Cargo.toml --target-dir work/probe/cargo -- --test-threads=1
cargo +1.95.0 test -q --locked --offline -j2 --manifest-path src/node115-orderbook/Cargo.toml --target-dir work/probe/cargo --test twap_secondary_take -- --test-threads=1
python3 -B "$p/verify.py" >work/orderbook13.log
diff -u "$p/offline.log" work/orderbook13.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

tests.log records 6 unit and 4 integration passes. verify.py includes the
exact rustc and Cargo flags. The 33 differential cases compare against decoded
multiply/shift and unsigned bounds, including count zero, equality, index+1,
9999/10000 and u64::MAX. The first word is the complement of the third.
Every case retains a live collision and consumes the secondary user even
on failure. Success also checks event fields given synthetic builder output.
Record::new rejects each corrupted sentinel input before continuation.
Swapping byte origins 16 and 17 in the take trace must fail provenance.

The log includes all 239 emitted prepare_secondary bytes and its one text
relocation at +0xe6, GOTPCREL to Rust deallocation with addend -4, on
reason cleanup. No masks. The arithmetic excerpt differs at offsets 12–17
including the extra byte ([rsi+16] versus [rcx], 18 versus 17 bytes).
No raw identity or registerable window claimed.

## Inference and limits

Asset, market and builder are logical roles inferred from these uses.
The valid-record precondition comes from the existing secondary constructor.
The model stops before native failure and assumes normal helper returns.
It does not recover allocator, panic, unwind, native event ABI, builder
internals or whole-function layout. Next connect the continuation at the
orderbook call site and validate status production. Full suite, hosted checks
and public PR review remain with integration.
