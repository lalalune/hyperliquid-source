# RE-001 #3914: expiry sweep exception-range counterexample

Component l1-shared; worker l1-shared-low; base f307a2aa4d.
Target Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The complete 804-byte FDE is `0x3be8660..0x3be8984`, below `0x44db400`.
This is partial validation, with no window registration or gate change.

## Bounded question and observations

Does the register-allocation residue in the existing
[expiry reconstruction](../RE-010-node115-agent-expiry-partial/README.md)
also affect exception metadata? Yes. Two fresh offline compilations preserve
the earlier result: 152 of 160 instructions agree after callee mapping;
eight differ by rbp/r13 allocation. Both linked `.text` hashes agree.
No register normalization receives byte credit.

The target and rebuilt CIE headers and initial CFA instructions agree,
as do the complete FDE instruction streams (excluding trailing zero
padding). The LSDA has six call-site records on each side, with identical
landing-pad offsets and action indexes. Two adjacent ranges differ:

| Row (zero based) | Target start,length | Compiled start,length | Landing pad | Action |
| --- | --- | --- | --- | --- |
| 1 | 224,394 | 224,396 | 749 | 0 |
| 2 | 618,113 | 620,111 | 0 | 0 |

Coordinates are bytes relative to the function start. The first changed
range ends immediately after the nonce `swap_remove` call: target call
`0x3be88c5..0x3be88ca` (offsets 613..618); rebuilt call offsets 615..620.
The target resumes an unprotected range at offset 618 and the rebuild at
620. Both ranges end at offset 731. Thus identical total body length and
CFA records do not imply identical exception ranges. The extra instruction
prefix bytes and later alignment explain this consistent two-byte shift;
that explanation is an inference from the known register-only residue.

`records.json` preserves both complete code bodies, both LSDA byte sequences,
parsed records, the compiled address, source hashes and linked `.text` hash.
No target operands are inserted into the Rust output. No captured binary runs.

## Reproduction and controls

From the repository root:

```sh
python3 -B research/work-items/RE-001-node115-l1shared-low-expiry-unwind/verify.py
python3 -B -m unittest discover -s tests -p test_l1shared_low_expiry_unwind_115.py -v
```

The verifier builds the unchanged committed prior harness twice into separate
fresh target directories using rustc 1.95.0 (59807616e 2026-04-14), edition
2021, opt-level 3, ThinLTO, overflow checks, its three library codegen units,
tikv-jemallocator 0.6.0 and `--emit-relocs`. Its existing Cargo.lock includes
cached registry num-traits 0.2.19 and autocfg 1.5.2; replay is offline but
does not claim empty-CARGO_HOME reproduction. No new Rust crate is added.
`--builds DIRECTORY` reads explicitly prebuilt `first` and `second` directories;
default replay always compiles both. Source hashes pin the reused harness.

170 controls mutate each CFA byte on either side and every call-site cell.
Three tests also check authenticated target records and source pins, mutate
the ULEB128 length directly in the target image, and reject silently replacing
the unequal exception table with an equal one. Only Python analysis runs.
The existing unwind reader supplies parsing; its source is pinned by this
packet's manifest along with the reused instruction comparator.

## Limitations and next question

CIE personality **presence** is compared, not personality destination
identity. The LSDA action/type region is retained raw, but its relocations,
type endpoints and action semantics are not closed by this packet. Code
callee mapping is the earlier diagnostic, not rule-(h) destination proof.
The comparison therefore cannot register the 804-byte function or close
whole-component unwind/identity gates. Next: find a source form that resolves
the register assignment, then recheck these exception boundaries along with
all code relocation destinations. Verification outcomes are in `offline.log`.
