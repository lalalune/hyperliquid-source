# RE-007 #3916 · Book rows feeding #115 average samples

Risk, Linux x86-64 node #115, ELF virtual addresses throughout.
Target `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and evidence base `35e1f98ed210f6f29a098700b47c42a10d8479a0`.

## Question and result

Which rows supply the two words consumed by `hl_avs_l1::Prices::add_samples`?
The [existing comparison](../RE-007-node115-risk-average-samples/records.json)
reports no direct caller. The new evidence binds three incoming indirect calls
to the same producer pattern. These are candidate cross-function edges for
the coordinator. No new implementation membership or gate credit.

| Caller FDE start | Loop | Call via 0x64e79e0 | State pointer field | Time / Vec at RSP + |
|---|---|---|---|---|
| 0x2bf2ed0 | 0x2bf4160 | 0x2bf42d6 | 0x7c8 | 0x250 / 0xd0 |
| 0x54cfa90 | 0x54d0db0 | 0x54d0f22 | 0x1338 | 0xb0 / 0x570 |
| 0x54d57b0 | 0x54d6a90 | 0x54d6bf9 | 0x7c8 | 0xa0 / 0x570 |

## Observations

* The three FF 15 references in .text resolve through one R_X86_64_RELATIVE
  to 0x447f950. The verifier checks full caller instruction boundaries,
  reads actual .eh_frame entries at the indexed locations and follows the
  conditional edges in each slice. See offline.log for loop and call bytes.
* Each slice reads length at +16. For nonempty input the allocation at
  0x6355830 takes length shifted left four. Starting at the pointer at +8,
  each iteration saves row[+0x110] across a call through 0x64e4e78 with
  RDI = row. Stores put the saved qword first and RAX second. Row and
  output advance 0x120 and 0x10 respectively. The empty branch uses
  pointer 8. Both paths form (length, pointer, length).
* The second slot resolves to 0x38d26a0. Its +0x108 word is appended before
  0x452aec0 and selected as fallback for a zero result. This distinguishes
  the computed second word from simply loading +0x108.
* On the in-bounds path, 0x38b7320 receives owner+0x1f8, owner+0x4c8 and
  owner in RDI, RCX and R8. The subsequent batch receives that owner,
  a fresh copy of the same 12 bytes and the constructed Vec. The batch
  reads +0x4c8 and uses the first word as the +0x238 map key. On update
  0x4525f90 receives the second word in RDX and first in RCX.
* The existing child object still differs at 23/360 bytes. All differences
  fall in six four-byte fields. The verifier decodes each field against the
  prior relocation record with no normalization or placement edits.

## Inferences and limits

Book, asset and price follow the [reference marks](../RE-010-node115-reference-marks/README.md)
and [oracle computation](../RE-007-i3916-risk-oracle-price-compute/README.md)
evidence. The loop in `src/node115-risk-average-samples/l1/src/lib.rs` is a
reconstruction. Its entry, or_default and update stand-ins and anchor are
build aids. No new Rust or newly compiled excerpts here.

The static interpreter checks lengths 0, 1 and 3 with distinct synthetic
words. Calls are opaque, caller-saved registers invalidated, and successful
allocation, in-bounds state selection and preservation of unrelated memory
assumed. It follows local branches from the length load, without proving
entry reachability, exception paths, arbitrary lengths, price units or
indirect references through other encodings. The helper and child checks
sample specific instructions. Next trace the upstream selection of the
source rows and owner offset. No captured execution or whole-ELF claim.

## Replay

From the repository root with the authenticated index available, run

```sh
make doctor
make verify
p=research/work-items/RE-007-node115-nested-risk-082-proof
python3 "$p/verify.py" >work/nested-risk-082.log
diff -u "$p/offline.log" work/nested-risk-082.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Only this README, verify.py, offline.log and their relative manifest are
added. The log records Python, Capstone (x86-64 detail mode) and pyelftools
versions. Two controls substitute other valid FDE destinations in private
copies of .rela.dyn, checking rejection at the expected call in all three
slices. No instruction bytes are changed.
