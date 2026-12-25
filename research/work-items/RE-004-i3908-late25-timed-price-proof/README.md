# RE-004 #3908 · Assets · Timed quote in the spot gas reply

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Assigned reference 04440a314c2fd3c12b49c4731ebc07161f27158d.
Inspected checkout 222005b74705fb0168d685e548a49d5494a5edfb had no
price-core diff against that reference.

RE-015-i3921-spot-deploy-gas-info-2f055b0 modeled current_gas as an
external call. RE-004-node115-part-assets-02-proof rebuilt the timed
quote separately. Does the caller consume the untouched price on any
failure, and can the real timed implementation supply both optional
amounts with the exact metadata scaling? This change joins the two
behaviors in src/node115-price-core/timed/lib.rs and tests/gas_info.rs.
It uses the existing node115-base guard and Chrono dependency. No new
dependencies, byte coverage or gate credit.

## Static observations

ELF virtual addresses. The verifier parses both .eh_frame records,
checks both complete body hashes and decodes 147 and 342 instructions.
offline.log includes selected instruction bytes, RELATIVE bindings,
and tag decisions. No normalization or catalogue difference list.

* The caller saves RSI in R12 and RCX in R15. It gets the bucket time
  from record +0x10 at 0x2f05600 before checking token +0x30 against
  metadata length +0x28. The row stride is 0x158 and decimals are at
  +0x49. The call at 0x2f0568c passes RSP, R12 and R15 through the
  slot resolving to 0x3be5790. An occupied record therefore still
  requires a valid bucket and token in this caller.
* The quote writes its tag at 0x3be57aa. Only 0x1a2 writes +8 at
  0x3be59ec. The caller nevertheless loads +8 at 0x2f05696. For
  0x18c and 0x18d the compare at 0x2f05879 routes to 0x2f05758.
  For 0xc4, subtracting 0x3d gives index 135. The signed dword at
  0x6431fc added to 0x642fe0 gives the same destination. The trace
  collapses the movsxd/add/jmp at 0x2f056b7..0x2f056c0 into this
  lookup. All three clear ECX and skip conversion and error drops.
  Only success enters 0x2f05884 and divides the returned word.
* The end amount independently tests the saved first qword and
  scales record +8 when present, including zero. The start amount
  comes from +0x28. Output +0/+0x10 are presence words. Absent
  floating payloads have no inferred value. Start seconds clamp at
  zero and the period is divided by 1000 with integer truncation.
* All 256 binary64 divisors at 0x7cab68 equal successive products
  by ten starting at one. The native Rust probe compares little-endian
  result bits with divisions using the ELF table. For an 8 ms period,
  4 ms elapsed and 108..100 endpoints, the midpoint is 104. A second
  occupied input uses u64::MAX as end. All 768 values agree. Redirecting
  the 0xc4 table entry to success and replacing divisor 25 with the
  rounded decimal power are detected separately in memory.

## Replay

From the repository root with work/ present. Tested on macOS arm64
with Python 3, Capstone 5.0.7, pyelftools 0.33 and Rust 1.95.0.
Only the independent native Rust tests and probe execute. Cargo uses
one job, locked offline release inputs and a temporary target under work/.

```sh
p=research/work-items/RE-004-i3908-late25-timed-price-proof
python3 -B "$p/verify.py" >work/recheck
diff -u "$p/offline.log" work/recheck
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
cargo +1.95.0 fmt --manifest-path src/node115-price-core/timed/Cargo.toml --check
CARGO_TARGET_DIR="$PWD/work/parent-target" cargo +1.95.0 test --release --locked --offline -j1 --manifest-path src/node115-price-core/Cargo.toml
```

Six timed tests passed. The separate five parent tests passed using
a scratch copy of the parent and its RE-014-price-core-115/target-smoke.tsv
fixture under work/parent because this isolated checkout omits prior packets.
Source SHA-256 values follow in lib.rs and tests/gas_info.rs order.

```
3963f20bc3db99b156cf7ddd3f6efba74a535d9d793abd32c7ddfdafdb74709e
f4633659d849c08fb9d09b85de949dbae97bdb352e252b3540020a059242c759
```

Gas field names are inferred. The safe projection assumes canonical
0/1 occupancy, immutable metadata reduced to decimals in token order,
valid timestamps for normal returns and nearest-even binary64. It
does not reproduce the error union, panic payloads or linked ABI.
No target execution, object match or whole-node claim. Whether every
producer initializes the full first qword canonically remains open.
