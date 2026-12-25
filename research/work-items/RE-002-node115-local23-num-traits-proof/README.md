# RE-002 #3929 · num-traits conversion unwind placement in two oracle collectors

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision `60f37a3dbb139b1a97a439870818732b3143ad35`.
Scope is vendored-crates at the risk consumer. All addresses are ELF VAs.
This packet adds the exception-table and call-frame placement left open by
[the oracle reconstruction](../RE-007-node115-oracle-decimal/README.md).
The ordinary calls and their code windows were already known.

## Finding

Both collectors can reach the same base-2 conversion worker through two
different frames. Only the later conversion has a local vector cleanup
if unwinding reaches the collector.

| Collector | LSDA | First search call | Loop conversion call | Landing pad | Resume call |
|---|---|---|---|---|---|
| 0x5b73430 | 0x3f7c54 | 0x5b734ae | 0x5b7364c | 0x5b73812 | 0x5b73839 |
| 0x5b99870 | 0x3fa21c | 0x5b998ee | 0x5b99a8c | 0x5b99c52 | 0x5b99c79 |

* The first search at collector offset +126 calls 0x57d68c0. That body
  splits the quotient from xmm1 and calls 0x5c43c60 at 0x57d6a17.
  The first LSDA interval [0,535) covers both the search and the
  allocation call at +214. Its landing-pad offset is zero.
* After a successful search the collector requests 96 bytes, stores four
  at rsp+16 and the returned pointer at rsp+24. The loop passes xmm0 and
  rdi = rsp+92 through the RELATIVE slot 0x64ebfd8 to 0x5c44de0.
  This wrapper calls 0x5c43c60 at 0x5c44e90. The collector tests the tag
  at rsp+92 and copies 16 bytes from rsp+96 on success. Ordinary conversion
  failure follows a branch independently of exception handling.
* Both 43-byte LSDAs encode [535,586) with action zero and pad +994.
  The six-byte call at +540 places return PC minus one at +545.
  The pad jumps to +996, saves the exception in rbx and tests rsp+16.
  For nonzero capacity it passes the pointer, 24 times capacity and zero
  through slot 0x64df4a0 to 0x635de30, consistent with sized deallocation.
  Both branches restore the exception to rdi and call the PLT entry for
  `_Unwind_Resume`. The 24-byte stride agrees with 96 bytes for four entries.
* The frame rules at the checked calls give CFA = rsp plus 464 in each
  collector, 336 in the first search, 32 in the wrapper and 80 at the
  three cold calls in the worker. The latter three functions have no LSDA.
  Push order and stack reservation independently predict the saved register
  locations and frame sizes. The return address is at CFA minus eight.

## Attribution and limits

The independent MIT OR Apache-2.0 source under
`src/node-runtime/vendor/num-traits-0.2.19` declares
`FromPrimitive::from_f64` in src/cast.rs around line 486. Its default tries
integer conversions. The matched rust_decimal 1.36.0 implementation instead
splits the float and calls `base2_to_decimal`. The trait name comes from
the source object's symbol in dep-vendored-crates-01 and the consumer
harness imports FromPrimitive. Neither establishes which num-traits
release supplied the target trait. Versions 0.2.14, 0.2.15, 0.2.18 and
0.2.19 remain unresolved by this evidence. No new byte coverage, build
graph, runtime panic reachability, full CFI equivalence or gate is claimed.

## Offline replay

From the repository root with work/ available, using Python 3.12.14,
pyelftools 0.33 and Capstone 5.0.7 in x86-64 detail mode on the original run:

```sh
p=research/work-items/RE-002-node115-local23-num-traits-proof
python3 -B "$p/verify.py" >work/recheck
diff -u "$p/offline.log" work/recheck
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

The verifier decodes five selected .eh_frame entries directly and checks
the LSDA pointers and call-site rows. It checks both hashes for each FDE
against research/byte-windows/{fp-risk,dep-vendored-crates-01}.json.
It compares the archived RE-007 source bytes directly, then resolves 66
four-byte fields using that packet's effective destinations. The two
[arithmetic bodies](../RE-002-node115-rust-decimal-arithmetic-link/README.md)
are already linked and compared verbatim. No stored difference list or
additional mask is used. All five comparisons have zero residual bytes.

For each collector an in-memory control changes the shared interval
boundary from +535 to +546, preserving table size, adjacent ranges and
valid instruction boundaries. Both tables still decode but assign +545
to the no-pad interval. The same cleanup predicate rejects both.
See [offline.log](offline.log) for hashes, counts, raw tables and addresses.
Only static reads were performed. No captured program was run.
