# Two store drops with the same offsets and different unwind destinations

RE-001 / #3906 / foundation / rust-core. Linux x86-64 node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

| Drop | Caller FDEs | Cleanup | Short-prefix control |
| --- | --- | --- | --- |
| 0x3d57260 | 0x3d59470, 0x3d5e200 | 0x3d540e0 | 0x3d560d0 |
| 0x3d8c110 | 0x36d9b60 | 0x3d82690 | 0x3d89580 |

Six loop calls advance by 160 bytes. Each drop checks two stores at
offsets 64 and 96. The small cases release deque allocations with
32- and 20-byte elements. The tree cases reach the separately
registered iterator helpers 0x3911120 and 0x39094e0. The probe
exposes both iterator drops so rustc retains separate helpers.

The relocation at +344 needs a different binding for each window.
The compiler's second-store cleanup matches both 171-byte targets
outside their two fields, each resolving to the allocator slot
and 0x39094e0. These cleanups receive no new credit.

Reducing the prefix to 32 bytes changes eleven displacement bytes
and reproduces both controls from the [state reader work](../RE-001-node115-state-json-readers).
The final 32 bytes of the model account for the observed row stride.
Their contents and the concrete application types remain unknown.
This comparison covers the drop functions only.

Run from the root with Rust 1.95.0, the Linux x86-64 target, Capstone
and the indexed node artifact.

    python3 research/work-items/RE-001-i3906-store-prefix/verify.py
    PYTHONPATH=tests python3 -m unittest test_store_prefix_115

Two complete 362-byte FDEs match one compiler specialization.
668/724 bytes are raw equal, with 668/668 outside fourteen relocation
fields. The verifier checks destinations per FDE and all 724
single-byte mutations. The v0 symbols identify the key widths.
