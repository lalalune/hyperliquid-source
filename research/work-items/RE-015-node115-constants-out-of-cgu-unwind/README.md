# RE-015 node 115: unwind identity of out-of-CGU constants windows (8 of 35 windows; partial)

Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Component: constants (issue 3909, identity gate, unwind item 5 of RE-001-node115-constants-scope-census).
Static only; the node is never executed. No byte window is registered or re-credited.

## Method (unwind.py)

Build: the harness of RE-015-node115-constants-table-data-identity (rustc 1.95.0, src/global-constants, feature node-json).
For each registered constants window outside the CGU `0x1772000..0x1779000` (35 at this commit), every harness FDE of
the same size is tried with the relocation-qualified body comparator of RE-015-node115-constants-cgu-unwind-identity.
For each pair found, the node and harness FDEs are compared: pc_range, augmentation length, CFA program bytes and LSDA.
The CFA programs contain no addresses, so byte equality is a strict check.

## Observed (offline.log, records.json)

| Node window(s) | Harness FDE | Size | Body raw-equal | pc_range | CFA program | LSDA |
| --- | --- | ---: | ---: | --- | --- | --- |
| Chain __FieldVisitor (json) `0x14be0b0`, `0x2690d70`, `0x46826b0`, `0x57c3470` | `0x3cec0` | 172 | 165 / 165 / 164 / 165 | equal | equal | none in both |
| AwsName visit_str (json) `0x14c07c0` | `0x36710` and `0x49b70` | 2,785 | 2,774 | equal | equal | none in both |
| scheduled_factor `0x15474d0` | `0x4db30` | 89 | 69 | equal | equal | none in both |
| Chain expecting `0x46ddb50`, `0x57d1bb0` | `0x3cf90` | 25 | 21 | equal | equal | none in both |

- 8 windows, 9 pairs: 9/9 pc_range equal, 9/9 augmentation length 0 = 0, 9/9 CFA programs byte-equal, 0 LSDAs, 0 presence mismatches.
- All 8 node FDEs use CIE `0xca6ed8` (zR), which RE-015-node115-constants-cgu-unwind-identity already shows byte-equal.
- 27 windows have no relocation-qualified body in this build and are listed in records.json `summary.unpaired`.
- Body raw-equal counts are printed for pairing only. They are not new credit: these windows are registered by earlier
  packets with their own sources. `0x15474d0` is a placed-operand window under policy review and is left untouched.

## Not covered

- Unwind of the 27 unpaired windows (they need the harnesses that produced them).
- .eh_frame_hdr table placement and absolute FDE positions.

## Reproduce

    cd research/work-items/RE-015-node115-constants-table-data-identity/harness && cargo +1.95.0 build --release --offline --locked
    python3 research/work-items/RE-015-node115-constants-out-of-cgu-unwind/unwind.py
    python3 -m unittest tests.test_constants_out_of_cgu_unwind_115 -v

The unit test needs no build: it compares the node CFA programs with the committed harness programs (ours-cfa.bin).
