# RE-001 #3906 Foundation raw pair materialization

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base d7d5fb30118068c03b3ff0db183e0d9d17b2c54c required manually supplied
split sizes. Independent src/node115-three-digit-decimal/lib.rs
40c50de7c67547f20401564b4d9b195ea6a1abc19dd1c0fe72514b4c6f412843
connects literal_input and split_raw. No lock changes.

## Reproduce

From Linux x86-64 repository root. Tool versions and selected linked VA
instructions with FDE records are in raw.txt. Only local Rust runs.

    d=research/work-items/RE-001-node115-three-digit-decimal
    for a in raw-pair raw-split literal-input release-dispatch ordinary-name standard-name ordinary-value pseudo-dispatch method-transfer; do
        bash "$d/$a/replay.sh" >"work/$a.log" && diff -u "$d/$a/raw.txt" "work/$a.log" || exit 1
    done
    cargo test --offline --locked --release --manifest-path src/node115-three-digit-decimal/Cargo.toml

## Evidence and comparison

177bb73 saves the offset after the zero index byte. The two calls at
177bb80 and 177bbb2 scan raw lengths and payloads (177bf56..177bf6d).
The success edge at 177bbbb reaches 177bd2a. The saved offset returns
at 177bd51 before calls at 177bd80 and 177bdb9. Both use r14 as
cursor state. With the reset at 177b598 the second split starts at
the first unconsumed byte. The descriptor at rsp+88 goes by stack
copy and rsp+148 goes by address to 17985c0 at 177bde5. See adjacent
raw-split and literal-input packets for callees.

The fixture builder records positions before appending payloads,
independently of scanning. It uses the target relocation, observed
split count and reset immediate for expected output. Eight encodings
per field including padded continuations, three starts, three tags,
two owner forms and three suffix sizes gave 3456/3456 matches.
Seven excluded inputs returned None without committing. Both count
and reset mutations failed. Eight prior replays matched and four
crate tests passed.

This is the successful raw branch up to the header call. Transactional
rejection is a projection boundary. Encoded and indexed branches,
failure cleanup, actual allocation and downstream lifetime are open.
No compiled comparison, masks, gate or registration requested.
Next trace the indexed name and single value split at 177bc99.
