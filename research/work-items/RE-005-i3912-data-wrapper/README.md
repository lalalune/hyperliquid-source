# RE-005 / #3912 — MessagePack data field and wrapped bytes

RE-005-action-writers-24064f0 previously identified the field and reported a
342-byte candidate for the 348-byte child. Here the same offline Rust build
produces both complete functions. The parent at 0x240eef0 takes the address
of the field at +0x60 at 0x240f20b, calls 0x24580c0 at 0x240f218 and tests
the returned discriminant. Only the two downstream functions are registered.

The outlined data_field preserves the constant key and wrapper name. The
secondary encoder uses a runtime name for the same byte type so the shared
newtype writer still has to handle the extension case. Named and compact
encoders preserve the conditional key write. At 0x245810b the tail transfer
resolves to 0x226b6b0, the same symbol selected from the compiler relocation.
The child chooses text or binary encoding and has cleanup edges for the
temporary string. The text formatter models that ownership boundary. Its
implementation and the outer record layout are outside the byte claim.

The verifier checks data, Unvalidated and expected tuple in both ELF inputs,
the registered helper boundaries, all 13 displacements and local branches.
409/455 bytes agree directly and 403/403 agree outside relocation fields.
Flipping one bit per byte either breaks comparison or changes a resolved
destination. No target code runs. The build follows RE-009-i3923-one-byte-f64
and uses the allocator model from RE-001-i3906-nested-row32.

From the repository root with the indexed node115 artifact, Capstone,
Python 3.11+ and Rust 1.95.0 with x86_64-unknown-linux-gnu installed, run

    python3 research/work-items/RE-005-i3912-data-wrapper/verify.py
    PYTHONPATH=tests python3 -m unittest test_data_wrapper_115
