# RE-010 / #3919 — Which result owns the wider row?

Exchange / rust-core, Linux x86-64 node #115, cb2be09603, ELF virtual
addresses. SHA-256 in records.json. RE-007-risk-spot-result kept both
exchange objects as unregistered controls. RE-010-i3919-exchange-decoder-links
traced their decoder family. This replay uses the original Rust compiler
sections at offsets 392 and 680 in the first packet's bodies.bin, with
the entire archive and metadata pinned. No new build is claimed.

| Model | Decoder | Result | Vector | Cleanup | Stride |
| --- | --- | --- | --- | --- | --- |
| SettledOutcomeSpec | 0x3339990 | 0x301ffc0 | 0x3da62a0 | 0x301bd10 | 192 |
| SettledQuestionSpec | 0x31ef750 | 0x30205c0 | 0x3da7ba0 | 0x301c380 | 96 |

Both paths originate twice in 0x3089400 and have the same four decoder
call offsets. All seven error tags select the same relative arms. A
cross-comparison swapping the two Rust sections differs only at +164
and +242 outside the compiler fields. These are the two shift amounts.

Each direct vector destructor advances its cursor by the corresponding
stride at +48 or +36. Each 94-byte cleanup calls the same vector function
at +7 and scales the capacity at +24 and +70. These three downstream
instructions independently select 192 or 96, even without the two
shift bytes in the result. This supports the width assignment. The
nominal Rust names remain inferred. Decoding the fields in each element
is outside the claim.

The replay checks 26 displacements, allocator and panic addends, both
hashbrown source coordinates and every byte mutation. 478/576 agree
directly, with all 472 non-field bytes equal. Only the two result FDEs
are registered. No executable runs.

From the root with Python 3.11+, Capstone 5 and indexed node115 run

    python3 research/work-items/RE-010-i3919-settled-result-width/verify.py
    PYTHONPATH=tests python3 -m unittest test_settled_result_width_115

For the original Rust 1.95.0 build see RE-007-risk-spot-result/run.sh.
