# An 80-byte descriptor stream record reaches a 24-byte vector loop

RE-015 / info-api / rust-core, #3921. Linux x86-64 hl-node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. All addresses are ELF virtual addresses.

The [descriptor inventory](../RE-015-node115-phase2-descriptor-emission/README.md) identifies the stream visitor at 0x4744b60. Its call at 0x474612c and three others at 0x474e239, 0x474e839 and 0x474eb1c advance a record cursor by 80 bytes around the call to 0x474dde0. The Rust model checks its outer size at compile time.

The cleanup subtracts two from the initial word and conditionally selects the difference on unsigned no-borrow. For 0 and 1 the fallback value is 1. For 2 the difference is zero and cleanup returns. For 3 it selects 1 again. The model uses a two-value inner tag and spare encodings for the outer variants. The machine dispatch alone cannot establish which other words are valid.

The value 1 selects the address at +40 and transfers to 0x474dae0 via PLT32 at +32. Remaining nonzero cases use capacity +8 and pointer +16, with a zero-capacity return. GOTPCREL at +53 selects slot 0x64df4a0 relocated to 0x635de30. Both fields are four bytes with addend -4. Moving one word of padding past the vector preserves the stride and changes only byte +30 from 40 to 32.

## Nested evidence

The [existing 192-byte vector](../RE-002-node115-hashbrown-wave20-glue-link/README.md) advances by 24. Both normal and unwind row calls reach 0x474e140, which itself contains the second of the four calls above. This cycle in the call graph does not imply every input recurses. The local row callback only models an out-of-line drop. Its body is different. The replay compares the whole vector outside six fields and checks all six destinations. Only the outer cleanup receives credit. A next step is to identify the row variants that own another record sequence.

## Replay

From the reference checkout with Rust 1.95.0 and Capstone 5.0.7 run

    python3 research/work-items/RE-015-i3921-descriptor-record/verify.py
    PYTHONPATH=tests python3 -m unittest test_descriptor_record_115

Compare stdout with offline.log. The full wrapper matches 50/58 raw and 50/50 outside relocation fields. Bit mutations cover every byte and both destinations. No captured code runs.

Superseded window (2026-12-22): the registry window for `0x474dde0` now comes from
`RE-002-node115-log4rs-console-vectored`, where a rustc 1.95.0 build of log4rs 1.3.0 gives core
`drop_in_place<log4rs::encode::pattern::parser::Piece>`, relocation-qualified equal to the 58 bytes. The 80-byte
record stepped over by `Parser::next` `0x4744b60` is log4rs `Piece`. The model here stays as the earlier
structural reading; it no longer carries a registry window.
