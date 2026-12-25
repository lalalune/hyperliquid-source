# RE-008 #3928 · Signer insertion sort frame

Staking, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working and Rust reference 911c12cc9dc33dd7a87220a8399674183ac1c90d.
Parent MIT bridge and probe, Rust 1.95.0 sysroot. Static ELF VAs,
exclusive ends. No execution of captured code or linker output.

## Replay

Run from the repository root with Python assertions enabled. The sibling
allocation recipe specifies ThinLTO and eight bridge units. replay.sh
varies only the probe unit count. offline.log records tools, inputs,
both complete text and frame comparisons and corruption checks.

    make fde-index
    q=research/work-items/RE-008-staking-signer-rows-3dbfff0/signer-insertion-frame
    bash "$q/replay.sh" >work/short.log
    cmp "$q/offline.log" work/short.log
    (cd "$q" && sha256sum -c MANIFEST.sha256)
    cargo test --locked --offline --manifest-path src/node115-staking/Cargo.toml --test snapshot_jailing --test signer_weights_115

## Observations

The target caller at 0x3bcb9a0 branches for length >=2 to 0x3bcba9a.
Below 21 it sets edx to one and calls 0x436ca80 at 0x3bcbaad.
Both Rust builds reach the specialization via owners and L1Map.
The sole GOTPCREL at +74 places memcmp slot 0x64dfb50 with S-4-P.
The text at 0x436ca80..0x436cb81 matches 253/257 raw and 257/257
placed in both configurations. Changing the slot or entry fails.

16 probe units preserve the 354-byte caller but emit an 88-byte
terminal frame including four extra zeros. Four units place the frame
at offset 96 of 408. The PC32 reference at 104 selects this exact
text. CIE 0xca6ed8 matches 24/24 raw. With the backward CIE distance
and signed field-relative text location placed, FDE 0xea29d8 matches
77/84 raw and 84/84 placed. No masks or trimming. Changing the length,
CIE, text location, range, first stack rule or last restore fails.
Two fresh builds per configuration agree.

## Limits

Only the 84 frame bytes extend the prior text comparison. Placement
uses target addresses. Four units grow the caller to 2603 bytes, so
single-build closure remains open. No shared code or CIE registration,
libc identity, original build or gate claimed. Next trace the two
indirect comparisons and verify unwind states on the early exit,
back edges and invalid-offset trap.
