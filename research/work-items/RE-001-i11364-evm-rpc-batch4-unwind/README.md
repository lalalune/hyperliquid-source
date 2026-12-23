# RE-001 · #11364 / #3922 · evm-rpc batch-4 unwind metadata

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Lead lane of evm-rpc. Question: do the 32 registered windows rebuilt by
[identity-batch-4](../RE-011-node115-evm-rpc-identity-batch-4/README.md)
(method registration builder 0x2a05f60 and 31 callback bodies, 7,776
code bytes) also reproduce their exception metadata?

## Result

| Record | Compared | Equal | Masks |
| --- | ---: | ---: | --- |
| FDE | 32 | 32 after masks, 0 raw | CIE pointer (4,4), initial location (8,4), LSDA pointer (17,4) |
| CIE (one, `zPLR`, at 0x103d604) | 32 bindings | 32 after mask | personality pointer, 4 bytes |
| LSDA | 32 (1,208 bytes) | 32 raw | none |

The masked fields are the only differing bytes: 11 per FDE (link-time
pointers) and 4 in the CIE. Ranges, augmentation and the complete
call-frame programs are equal. No LSDA has relocations or a type table
entry needing one. Each target LSDA decodes within the compared length
and the next target LSDA does not start inside it.

## Method

[unwind.py](unwind.py) runs the build script of the
[batch-4 object capture](../RE-011-i3922-evm-rpc-batch4-objects/README.md)
into a new temporary directory (or reuses one with `--build`), reads the
post-LTO object, and for every capture record (a compiled function
placed on a registered window) takes the function section, its FDE and
CIE from `.eh_frame` (bound through the initial-location relocation),
and its LSDA through the FDE LSDA relocation. Target records come from
`tools/fde_extents.py` over the pinned binary; LSDAs are decoded with
`RE-002-node115-elf-relro-lsda/census.py`. The values in the masked
fields are not compared.

Controls: a one-byte change and a truncation of the rebuilt FDE and CIE
are each rejected.

## Reproduce

    python3 research/work-items/RE-001-i11364-evm-rpc-batch4-unwind/unwind.py
    python3 tools/run_tests.py --only tests/test_evm_rpc_i11364_batch4_unwind_115.py

[offline.log](offline.log) holds the output of a run that rebuilt the
harness; [measurements.json](measurements.json) every record, digest
and differing offset.
