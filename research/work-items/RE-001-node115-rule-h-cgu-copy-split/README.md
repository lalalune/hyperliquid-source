# RE-001-node115-rule-h-cgu-copy-split

Read-only follow-up to RE-001-node115-shared-source-rule-h-census for Linux x86-64 node #115 (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`). It changes no registry entry, retires nothing and flips no gate.

Question: some registered twins share one source body even though their relocation fields reach different addresses (b30c817e3f argues that these are CGU copies of the same function). Of the windows that fail strict rule (h), how many differ only because they reach copies, and how many reach different code or data?

## Method (`split.py`)

Groups and classes are those of `census.py` from the census packet, which the script imports. Each window outside the largest destination class is compared with the reference window, the lowest-address member of the largest class. For each relocation field (PC32, PLT32, GOTPCREL, GOTPCRELX, REX_GOTPCRELX), the real destination is P + disp32 + (end of instruction - P), using capstone to decode the target window. The census adds P + disp32 only, which is enough to test equality.

For each differing site:

- **code-copy / code-different**: both destinations are `.eh_frame_hdr` starts. They count as copies when their FDE lengths are equal and the bodies are byte-equal after zeroing every rel32 branch immediate and every RIP-relative displacement. This is one level deep: callees of callees are not compared.
- **data-equal64 / data-pointer-copy**: the 64 bytes at both destinations are equal after applying `.rela.dyn` (the binary is ET_DYN, so pointer words in `.data.rel.ro`/`.got` are filled at load time; RELATIVE gives the address, R_X86_64_64/GLOB_DAT give a symbol). Words may also differ when both hold pointers to code copies.
- **data-different**: the first byte differs.
- **data-differs-after-byte0**: the first byte is equal and a later byte differs. The object length is unknown. The spot check shows 1-byte literals (`e`, `x`, `d`) loaded one at a time from different string pools, so a difference after byte 0 can fall outside the object.

Window verdicts:
- **copy-equivalent**: every differing site is a copy.
- **different**: some site is code-different or data-different, or a field is missing.
- **ambiguous**: anything else.

## Observations (registry at the commit in `offline.log`)

Windows outside the largest class (the census lower bound at this commit): **10,492 windows / 7,439,937 B**.

| verdict | windows | bytes | first-party windows | first-party bytes |
|---|---:|---:|---:|---:|
| copy-equivalent | 2,398 | 777,643 | 177 | 76,361 |
| ambiguous | 1,382 | 692,395 | 403 | 187,984 |
| different | 6,712 | 5,969,899 | 1,208 | 1,547,942 |

Sites: 48,223 code-copy, 9,616 code-different, 9,359 data-different, 11,353 data-differs-after-byte0, 6,659 data-equal64, 1,343 data-pointer-copy, 25 unreadable, 1 code site that is not an FDE start. Per-component rows are in `offline.log`, and every window id with its reference and site kinds is in `split.json`.

Spot checks (`split.py --pairs` and `spot.py`, in `offline.log`):
- 0x231e050 / 0x43bd910: code-copy (FDE length 142 both).
- 0x25e8750 / 0x41c6110: code-different (FDE length 1184 vs 1270). This site is in fees rmp window 0x44f6ac0 against reference 0x293e850.
- 0x60c982 / 0x7d0ea0: data-differs-after-byte0 (both start with `x`).

## Inferences

- Even if CGU copies counted as equal callees, at least 6,712 windows / 5.97 MB (first-party 1,208 / 1.55 MB) would still fail rule (h). Their shared source reaches a different function body or a datum with a different first byte.
- Being lenient about CGU copies would save at most 2,398 + 1,382 windows (1.47 MB). That ceiling assumes every ambiguous window resolves as a copy.

## Unknowns

- Copies are checked one level deep. A code-copy whose own callees differ (for example, the same generic over a different type behind a vtable) could still be a different instantiation, so copy-equivalent is an upper bound for real copies.
- Data object lengths are unknown, which is what the ambiguous bucket holds.
- Absolute (R_X86_64_64) and TLS fields inside windows are not compared, as in the census.
