# RE-009 #3910: unwind record of the line count 0x1500e50

- Target: `artifacts/node/115/hl-node`, node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed as data, never executed).
- Code: [RE-009-i3910-storage-dec24-file-line-count](../RE-009-i3910-storage-dec24-file-line-count/README.md), 1,083 B.

The compiled FDE range, CFA program, CIE, personality, LSDA, type entries and `.eh_frame_hdr` entry equal those of #115.
The harness is built twice in separate folders with empty `CARGO_HOME`s; both builds give the same record. The earlier
probe in [RE-012-node115-startup-count-1500e50](../RE-012-node115-startup-count-1500e50/README.md) had another LSDA.
The table names the component of the registered row, foundation.

    python3 -B research/work-items/RE-009-i3910-storage-dec24-file-line-count-unwind/verify.py --self-test --rebuild

`--self-test` rejects ten corruptions. The objects are not linked. No gate changes.
