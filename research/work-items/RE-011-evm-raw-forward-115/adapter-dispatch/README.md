# RE-011 #3922 Raw string adapter dispatch

evm-rpc, Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 2cf2080ba744ff67215e650b34be837da79db7bc. This extends the parent
convert_string edge at ELF VA 0x1702f17. The existing 310-byte adapter
comparison qualifies outside relocations. It leaves the selected operation
tables unresolved in that comparison.

## Reproduce

From repository root, with versions in offline.log, use the released
bytes 1.11.1 archive (upstream MIT, digest checked before extraction).
No Cargo dependency changes or target execution.

    mkdir -p work/i3922
    p=research/work-items/RE-011-evm-raw-forward-115/adapter-dispatch
    curl -fsSL https://static.crates.io/crates/bytes/bytes-1.11.1.crate -o work/i3922/bytes-1.11.1.crate
    python3 "$p/check.py" work/i3922/bytes-1.11.1.crate > work/i3922/replay
    cmp work/i3922/replay "$p/offline.log"

## Evidence

The log includes the complete adapter and every target and object helper
in hex. Two independent rustc object builds with std, opt 3 and overflow
checks reproduce all four tables and their source bodies. Each object has
five absolute 64-bit function relocations per table with zero addends.
Match in order against the ELF RELATIVE addends using the catalogued
Rust symbol roles, verifying each destination's FDE extent, complete hash
and existing relocation qualification. At 0x16ef3ba empty selects static
0x6403fc0. At 0x16ef3a2 unequal lengths select shared 0x6404008.
At 0x16ef36a and 0x16ef3cf even and odd full buffers select 0x64040e8
and 0x64040c0 through GOT slots 0x64df8c0 and 0x64df8c8 respectively.
Both use 0x161c5b0 for uniqueness. The final entries resolve to
0x161c4c0 and 0x161c3f0. Only the even variant clears the low tag
before recovering the allocation at 0x161c505.

## Results and limitations

20/20 role edges across 19 distinct helpers. Four single-byte mutations
and 20 pair swaps rejected. All 160 raw table bytes are relocation
placeholders. No standalone registration requested. Of 19 distinct fresh
object comparisons four are raw equal, ten differ at equal length and
five differ in extent. No masks, truncation or new code credit. Existing
catalogue labels support role inference, including aliases. Production
version, recursive callees, full link and identity gate remain open.
Next reconstruct how the adapter constructs the selected buffer words.
