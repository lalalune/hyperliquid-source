# RE-002 #3929 — auto_impl consumer dispatch in the #115 block length loop

Component evm-rpc, dependency group vendored-crates. Linux x86-64 node #115
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Assigned revision `ba5a3c6178520cae7e6bfb38ef0ab7b28779f0e8`.
The shared checkout advanced during analysis. Reference revision
`6670d3d45ec602add82c776f12ab49f3c804f210` has no diff from the assignment
for the three vendor trees or the prior envelope-length packet used here.
Only this packet changes.

## Finding

The caller at ELF VA 0x1720443 passes a pointer to an inline 336-byte
element in RDI. The loop loads the count and base from stack offsets 0x8b8
and 0x8b0, multiplies the count by 0x150, adds the RAX result to RBP with
a carry exit and advances RBX by 0x150. At 0x1756750 the callee saves
the element pointer in RBX, loads a qword index from [RDI], advances RDI
by 16 and uses signed dwords relative to 0x480ce0. No extra pointer load
for a reference wrapper occurs at this boundary.

The new check follows the separate 20-byte table through the first call
in each arm and into a variant-specific overflow branch. All five branches
reach a relocated Rust Location whose file, line and column select the
corresponding signed length or fields expression in alloy-consensus 2.1.1.
The expected order comes from EthereumTxEnvelope in transaction/envelope.rs.
All addresses and offsets below are hexadecimal.

| Index | Variant | Arm | Variant helper | Location | Inferred signature start |
|---|---|---|---|---|---|
| 0 | Legacy | 175676b | 1432a30 | legacy.rs:132:30 | +a0 |
| 1 | Eip2930 | 17569e4 | 14301f0 | eip2930.rs:84:9 | +b0 |
| 2 | Eip1559 | 17568a8 | 142dc20 | eip1559.rs:99:9 | +c0 |
| 3 | Eip4844 | 17569c6 | 142b800 | eip4844.rs:859:9 | +e0 |
| 4 | Eip7702 | 175678a | 1428d10 | eip7702.rs:100:9 | +d0 |

Index 3 calls 0x17171a0 directly. Its transaction/rlp.rs:62:9 overflow
site agrees with the type-byte addition. The nested call at 0x17171a4
uses R_X86_64_RELATIVE slot 0x64df900. Line 859 is in the plain
TxEip4844 impl, distinct from the variant and sidecar implementations.
Indices 0 and 3 pass RBX-relative addresses in RSI. The other three read
eight consecutive qwords in the inlined length calculation. The signature
interpretation assumes the local RlpEcdsaEncodableTx API and the two
32-byte quantities in rlp_rs_len. No full signature layout is claimed.

## Source and limits

The independent tree at `src/node115-db/vendor/auto_impl-1.4.0` is a
MIT OR Apache-2.0 proc macro. Its src/gen.rs forwards borrowed methods to
the proxy type parameter with self. The comparison sources annotate
Encodable2718 with & and RlpEcdsaEncodableTx with & and Arc. The target
network length overflow site maps to alloy-eips/src/eip2718.rs:297:13.
These observations identify consumer behavior. A concrete implementation
and an optimized forwarding call can have the same ABI. Neither macro use
in the target nor a choice among 1.2.0, 1.3.0 and 1.4.0 follows. A next
question is whether a surviving out-of-line proxy takes a second level
of indirection for this trait.

RE-011-i3922-alloy-envelope-length previously identified network_len.
We use its bodies.bin and records.json as comparison inputs, verify both
body hashes and independently recompute 71 differing bytes of 1,085.
All fall in 18 four-byte PC32, PLT32 or GOTPCREL fields. No other masks.
The jump table and nested slot lie outside this comparison. Swapping
entries 1 and 2 or redirecting the nested slot to the valid Eip7702 helper
leaves the compared body intact. Both in-memory controls fail the source
mapping. The log includes the raw table, loop, dispatch prefix, FDEs and
resolved edges. Scope excludes a fresh build, complete relocation or
unwind equivalence, runtime testing and milestone credit.

## Offline replay

From the repository root with Python 3.12.14, Capstone 5.0.7 and
pyelftools 0.33 as tested on macOS arm64. The verifier reads files only.
The isolated worker replayed a copy under work/ with the shared repository
as current directory to access prior evidence.

```sh
P=research/work-items/RE-002-node115-local23-auto-impl-proof
python3 -B "$P/verify.py" >work/recheck
diff -u "$P/offline.log" work/recheck
(cd "$P" && shasum -a 256 -c MANIFEST.sha256)
```
