# RE-001-node115-rule-h-cgu-copy-split

Read-only follow-up to RE-001-node115-shared-source-rule-h-census for Linux x86-64 node #115 (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`). It changes no registry entry, retires nothing and flips no gate.

Question: some registered twins share one source body even though their relocation fields reach different addresses (b30c817e3f argues that these are CGU copies of the same function). Of the windows that fail strict rule (h), how many differ only because they reach copies, and how many reach different code or data?

## Method (`split.py`)

Groups and classes are those of `census.py` from the census packet, which the script imports. Each window outside the largest destination class is compared with the reference window, the lowest-address member of the largest class. For each relocation field (PC32, PLT32, GOTPCREL, GOTPCRELX, REX_GOTPCRELX), the real destination is P + disp32 + (end of instruction - P), using capstone to decode the target window. The census adds P + disp32 only, which is enough to test equality.

For each differing site:

- **code-copy / code-different**: both destinations are `.eh_frame_hdr` starts. They count as copies when their FDE lengths are equal and the bodies are byte-equal after zeroing every rel32 branch immediate and every RIP-relative displacement. This is one level deep.
- **jump-table-equal**: the destination is a table of int32 offsets relative to its own base. Each entry decodes as base + entry, and the targets fall at the same offsets inside both windows. Equal tables at different addresses hold different bytes, so this test runs before any byte comparison.
- **data-equal64 / data-pointer-copy**: the 64 bytes at both destinations are equal after applying `.rela.dyn` (the binary is ET_DYN; RELATIVE gives the address, R_X86_64_64/GLOB_DAT give a symbol). Words may also differ when they point to code copies or to data with equal content, followed one level: a fat `&str` (pointer followed by an equal length of at most 4096) compares its length, and any other data pointer compares 16 bytes.
- **data-different**: the first byte differs after those rules.
- **data-differs-after-byte0**: the first byte is equal and a later byte differs. The object length is unknown. The spot check shows 1-byte literals loaded one at a time from different string pools.

Window verdicts:
- **copy-equivalent**: every differing site is a copy.
- **different**: some site is code-different or data-different, or a field is missing.
- **ambiguous**: anything else.

## Observations (registry at the commit in `offline.log`)

Windows outside the largest class (the census lower bound at this commit): **10,596 windows / 7,752,064 B**.

| verdict | windows | bytes | first-party windows | first-party bytes |
|---|---:|---:|---:|---:|
| copy-equivalent | 3,216 | 1,448,639 | 379 | 354,747 |
| ambiguous | 2,289 | 3,078,390 | 579 | 509,358 |
| different | 5,091 | 3,225,035 | 843 | 954,174 |

Sites: 51,556 code-copy, 9,632 code-different, 3,787 jump-table-equal, 7,390 data-pointer-copy, 6,930 data-equal64, 793 data-different, 11,488 data-differs-after-byte0, 25 unreadable, and 1 code site that is not an FDE start. Per-component rows are in `offline.log`; every window id with its reference and site kinds is in `split.json`.

Spot checks (`split.py --pairs` and `spot.py`, in `offline.log`):
- 0x231e050 / 0x43bd910: code-copy (FDE length 142 both).
- 0x25e8750 / 0x41c6110: code-different (FDE length 1184 vs 1270), the callee of fees rmp window 0x44f6ac0 against reference 0x293e850.
- 0x60c982 / 0x7d0ea0: data-differs-after-byte0 (both start with `x`).
- 0x5d8c04 / 0x92cc70: jump-table-equal for windows 0x1fb1f90 / 0x568e750 (RE-002-node115-deps-wave-requests). Their first bytes differ.

## Revision (audit review finding)

The first version (da99cd100b) compared data bytes literally. It counted 6,712 windows / 5.97 MB as different, and that overstated the total in two ways. First, jump tables hold base-relative entries. Second, `&str` arrays (serde error pieces such as `struct SpotSendAction with 6 elements`) point to equal literals at different addresses. Both are now decoded as described above. All numbers in this README come from the rerun.

## Inferences

- Even if CGU copies counted as equal callees, at least 5,091 windows / 3.23 MB (first-party 843 / 0.95 MB) would still fail rule (h). Most of them reach a callee whose body differs (9,632 code-different sites).
- Being lenient about CGU copies would save at most 3,216 + 2,289 windows (4.53 MB). That ceiling assumes every ambiguous window resolves as a copy.

## Unknowns

- Copies are checked one level deep. A code-copy whose own callees differ could still be a different instantiation, so copy-equivalent is an upper bound for real copies.
- Data object lengths are unknown, which is what the ambiguous bucket holds. Tables with a base other than their own address are not decoded.
- Absolute (R_X86_64_64) and TLS fields inside windows are not compared, as in the census.
