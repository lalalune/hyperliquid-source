# RE-002 #3929 · derive_more and the 0x0809 result buffer

Component evm, vendored-crates. Base `2730dc4115d00be2e87b87d8072dd0ff08347a48`.
Linux x86-64 node #115 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Finding

The first allocation carries the encoded word all the way to the caller.
This corrects the second-allocation copy described in
`RE-011-node115-l1-block-number-precompile/README.md`. The other 32-byte
allocation fits the encoder's four-entry suffix offset stack. The existing
`RE-011-node115-nested-evm-088-proof` covers exceptional cleanup. Here the
question is which allocation survives normal success and how the derived
mutable range maps into its bytes.

## Observed on #115

All addresses are ELF VAs. The verifier reads the two indexed .eh_frame
FDEs' signed PC-relative starts and lengths directly and decodes both text
ranges. It checks selected blocks on the enabled, admitted success path.

* The 20-byte key comparison ending at 0x38be150 selects the LEA at
  0x38be2f0. Row 0x646e620 has key 0x0809 and a RELATIVE at +24 to
  0x38e3b40. With outer result O saved at rsp+16, the indirect call at
  0x38be477 passes O+8 as the nested result. The caller writes tag 1 at O.
* After loading [self+48] then [context+40], two calls to 0x6355830
  request 32 each. A survives in RBX, B in RAX. Their null branches pass
  (1,32) and (8,32) to the same helper, consistent with alignment and size.
  B receives a single machine word 32. Stores at 0x38e3be0, 0x38e3be3
  and 0x38e3beb fill A[0..16], A[16..24] and A[24..32] with zeros,
  zeros and the byte-swapped input. At 0x38e3bf9 the arguments to
  0x635de30 are B,32,0. Allocator names follow the prior placed object.
* A is spilled to rsp+16 and reloaded into RCX. The success stores put
  A at O+16, length 32 at O+24 and gas at O+40. There is no transfer
  of the encoded payload to B. This assumes ordinary SysV callee saves
  and the enabled dispatcher path. Disabled-set logic was outside scope.

## Independent source evidence

Under `src/node115-l1-block-number-precompile`, lib.rs converts a u64
through SolValue::abi_encode into Bytes. Cargo.lock resolves the MIT
`vendor/derive_more-2.1.1/Cargo.toml` and derive_more-impl 2.1.1.
The facade reexports IndexMut. The implementation in src/index_mut.rs
forwards the index to the single field. Alloy primitives 1.7.3 derives
it on transparent FixedBytes in src/bits/fixed.rs.

The dev build's MIR for Alloy sol types 1.7.3 IntBitCount<64>::tokenize_uint
selects FixedBytes<32>::index_mut with RangeFrom<usize>. The zero word
takes the big-endian bytes at WORD_MSB = 32 - 8 with SKIP_BYTES = 0.
In src/abi/encoder.rs, with_capacity reserves one word for this value
and four usize elements for suffix_offset. The tuple encoder in token.rs
pushes a one-word head offset, scaled by 32. This explains both alignments
and B's initial 32. The scratch type remains inferred on #115.

The native probe records allocation layouts and pointer identities using
System, verifies the derived tail starts at byte 24 and compares it with
the actual encoder and Bytes conversion. All 67 inputs (zero, maximum,
one asymmetric pattern and every single bit) agree with the decoded stores.
Three in-memory corruptions redirect the final payload store to B, shift
its offset by one or move the result pointer store. Each fails the local
instruction check independently of hashing.

The fp-evm source slice is the original batch-1 body.bin. At
`3a2ab957b183a2955a8848616ff36a956d078d9c` it sits two levels below
the active window. Replaying on the now fully placed body leaves no
differences to exercise the eleven displacement checks. The verifier
authenticates both successor slices and the exact live body first, then
uses the original for this comparison. Direct comparison gives 385/429 equal
bytes and 44 differences at 11 decoded displacement fields. No masks or
patches. This does not rebuild the full callback or resolve every helper.
No added coverage or gate claim. The inlined stores cannot distinguish
handwritten indexing or derive_more 0.99.20, 2.0.1 or 2.1.1 in the target.
The next attribution question is whether another consumer retains a
version-specific macro diagnostic or callable implementation.

## Replay

From repository root with work/ present, Python 3.11+ (tested 3.12.14),
Capstone 5.0.7, pyelftools 0.33 and rustup Rust 1.95.0 on a 64-bit host.
Tested on macOS arm64. Only the independent encoder probe and build
dependencies run. Cargo uses the existing manifest offline, locked, one
job, dev profile, emitting MIR and link output under work/local23-derive-more.
The isolated checkout test used a temporary script copy in work/ resolving
the existing batch-1 source slice from the read-only checkout. Cargo
warnings go to stderr. The log contains deterministic stdout.

```sh
p=research/work-items/RE-002-node115-local23-derive-more-proof
python3 -B "$p/verify.py" >work/recheck
diff -u "$p/offline.log" work/recheck
rustfmt +1.95.0 --edition 2021 --check "$p/probe.rs"
shasum -a 256 -c "$p/MANIFEST.sha256"
```
