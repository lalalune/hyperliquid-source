# RE-009 #3923 · What does the maintenance argument force publish?

ABCI, Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 40cf3d79b. [Before](before.log) extracts the two maintenance cold
references and shim call from adde3770b. [Offline replay](offline.log)
checks the output ownership and allocation edges directly in linked ELF VAs.

## Observations

* The dispatcher and prune LEAs at 0x4d98ee8 and 0x38c644d name
  0x64f01c0. Its RELATIVE initializer 0x1568de0 saves the return buffer
  at RSP+0x78. After [final trim](../../RE-001-node115-foundation-build-mode/README.md)
  at 0x15695bb, zero length skips allocation and copy, setting R14 to 1.
  The stores at 0x156960e..0x1569618 produce (0,1,0).
* Positive length n goes to 0x6355830 via 0x15695e0 and slot 0x64df480.
  Unsigned n > 4096 jumps to 0x63558c0. At 4096 the initial index
  is still (n+7)>>3 = 512. Later checks may also divert small requests.
  On success 0x15695fb calls memcpy@GLIBC_2.14 with the new pointer,
  trim pointer and n. The result is (n,new pointer,n). The old buffer
  goes through 0x64df4a0 only for nonzero original capacity, independently
  of trimmed length. Shim 0x155fd80 copies length then the first 16 bytes
  on normal return. Both accessor exits return the last two words.
* A null allocation takes 0x156967e with EDI=1 into 0x141e264,
  distinct from the sign-bit length guard with EDI=0. The former takes
  0x141e273. Two argument swaps at 0x141e251 and 0x5c827a0 restore
  (1,n) before 0x5c9af00 packs the pair. Via 0x5c78370 the handler
  dispatch at 0x5c81164 uses the pointer in 0x64fffb8 or fallback
  0x5c9ad9a if null. Neither branch through the error helper has a
  normal edge to the result stores.

## Interpretation and limits

For a nonempty result the cache owns a separate copy even when trim leaves the slice unchanged.
The allocator cutoff concerns final UTF-8 bytes. It imposes no demonstrated
argument limit. The [prior accessor census](../../RE-005-node115-lu-lazylock-consumers/README.md)
found discarded pairs. No maintenance decision based on these bytes is
established. Next identify writers to the handler slot. Runtime selection,
allocator internals and unwind closure remain open. Static only, no source
comparison, masks or gate change.

## Replay

From root after `make index fde-index`, Python 3.12.3 and GNU binutils
2.42. check.py decodes selected instructions from FDE starts (unwind
extents only), checks relocations, rejects four altered decoded instructions
and evaluates six size cases from the checked comparison and index arithmetic.

```sh
set -eo pipefail
d=research/work-items/RE-009-node115-maintenance-argument-cache/consumers
git show 149a48ba37b8d5bb14c60012af266a3533bbec06:${d%/*}/after.log | grep -E '^RELATIVE 0x64f01c0|^(4d98ee8|38c644d|155fda2) ' | diff - "$d/before.log"
python3 "$d/check.py" | diff - "$d/offline.log"
python3 -O "$d/check.py" | diff - "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```
