# RE-002 #3929 · rustc-hash at two 32-byte map consumers

Component `vendored-crates`, local23-rustc-hash. Static Linux x86-64 node #115
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference revision `60f37a3dbb139b1a97a439870818732b3143ad35`. Packet code MIT.

## Finding

The near-miss discussion in `RE-006-node115-forward1-map-readback` correctly
separates these functions from its index map, but calls the constants
SipHash-family. Both bodies implement a single raw 32-byte FxHasher write
followed by a 20-bit left rotation and a hashbrown-style table operation.
The new evidence binds this computation to insert and remove, their callers
and the insert growth edge. It is independent of the existing string hash
at 0x2f1b310.

All addresses are ELF VAs. The verifier decodes the signed PC-relative
initial location and range from five .eh_frame records, checks their CIEs
and reads .text via section offsets. The log records instructions from
linear disassembly at each caller entry through the relevant call site
(with only selected ranges printed).

| Operation inferred from probe | Complete FDE range | Direct caller and call VA | Raw equal |
|---|---|---|---|
| insert | 0x4ef8240..0x4ef843d | 0x4fbb4c0 at 0x4fbb560 | 460/509 |
| remove | 0x4ef8e20..0x4ef8fbe | 0x4fbc3c0 at 0x4fbc480 | 376/414 |

* At 0x4fbb535 the unsigned count at [rbx+32] above 999999 bypasses
  insertion, even before a possible replacement. Thus 999999 still reaches
  this call and 1000000 skips it. RDI points to rbx+8, RSI to a stack
  copy of two 16-byte loads and RDX holds the 8-byte value. The caller
  ignores the result. The count is map+24, also decremented on removal.
* At 0x4fbc43f a zero count skips the loop. Otherwise the caller advances
  through 40-byte input records and passes each record address in RSI.
  On RAX != 1 it skips the update. On a hit RDX comes from the final
  eight bytes of the 40-byte bucket, after the key. INC and CMOVE with
  all ones saturate MAX to MAX. Unsigned CMOVA then writes
  `max(previous, removed.saturating_add(1))` through R13. This supports
  an Option-like tag and unsigned payload. Shared layout does not prove
  these callers operate on the same live instance.
* Insert+394 is R_X86_64_PC32 with addend -5 (trailing SHUFPD immediate).
  Target 0x450790 agrees in all 16 bytes with the object constant.
  Insert+470 is GOTPCREL with addend -4 for reserve_rehash. The call at
  0x4ef8414 reaches slot 0x64eba10 with R_X86_64_RELATIVE addend 0x4efb270.
  That 1450-byte FDE independently reads four words at bucket-relative
  offsets -40 through -16 and repeats the mix and rotate at 0x4efb36d..0x4efb3c0.
  The helper body and its outbound edges remain unmatched.

## Comparison and limits

The independent probe uses std via the licensed FxHashMap alias and
implements Hash by writing the bytes directly. For little-endian words
w0..w3, let M xor the low and high halves of an unsigned 128-bit product.
The 2.1.0 src/lib.rs hash_bytes loop runs once, then consumes the suffix.
With A, B and C denoting SEED1, SEED2 and PREVENT_TRIVIAL_ZERO_COLLAPSE,
the result before finish is
`(M(B ^ w2, M(A ^ w0, C ^ w1) ^ w3) ^ 32) * K` modulo 2^64.
There is no separate length-prefix write. The verifier compares decoded
expressions for the output register over offsets [11,90) in insert and
[2,81) in remove, sorting commutative operands. It assumes readable stable
input and compares the hash value only, excluding incidental flags and
scratch registers. Multiplicands and independent loads change order.
All 41 and 38 non-relocation byte differences respectively lie in these
regions. No byte normalization or catalogue offsets are used. The log
includes both hashes per comparison and every differing offset.

The two builds from src/node115-base/vendor/rustc-hash-2.1.0 agree on
both text sections. The sibling 2.1.1 build gives rotate 26 in both.
Flipping the low bit of each target rotation in memory gives 21 and
fails the same expression comparison without relying on a digest failure.
The db vendor 1.1.0 source uses rotate-5/XOR and a different multiplier.
These are independent tree inputs (Apache-2.0 or MIT). Neither the vendor
paths nor the supplied 2.1.1/2.1.2/2.1.3 list verifies target dependencies.
Only 2.1.0 and 2.1.1 were built here. Compatible implementations, exact
release, feature set, original key type and build flags remain unresolved.
No whole-function byte match, first-party credit or gate change is claimed.
The next question is which outer constructors supply these two map references.

## Offline replay

Run from the repository root with work/ present. Tested on macOS arm64
with Python 3.12.14, pyelftools 0.33, Capstone 5.0.7 and installed rustc
1.95.0 (59807616e) plus x86_64-unknown-linux-gnu std. The script invokes
rustc directly with edition 2021, -O, std feature for the rlib and
--emit=obj for the probe. Temporary builds stay under work/. No Cargo,
linking, target execution or network access is required.

```sh
p=research/work-items/RE-002-node115-local23-rustc-hash-proof
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/verify.py" >work/recheck
diff -u "$p/offline.log" work/recheck
```
