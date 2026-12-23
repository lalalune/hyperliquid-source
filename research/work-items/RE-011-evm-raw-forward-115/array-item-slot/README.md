# RE-011 #3922 Array item cursor and partial writes

evm-rpc Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base c8680cafcbb750bdcee75ab884be81c02ae7ba66. Independent Rust in
src/node115-raw-hex-decoder/src/item.rs exported through lib.rs.

## Reproduce

From repository root with existing Cargo.lock and Linux rustc 1.95.0.
Only synthetic local Rust probes execute. Versions and static bytes in offline.log.

    p=research/work-items/RE-011-evm-raw-forward-115/array-item-slot
    python3 "$p/check.py" >work/item.log && cmp work/item.log "$p/offline.log"
    cargo test --offline --locked --manifest-path src/node115-raw-hex-decoder/Cargo.toml --target-dir work/i3922/test

## Evidence

Change types: non-ui

Proof of change: Previously the array visitor required preclassified items.
Call 0x16ef1a6 reaches [0x1705750,0x17058fd), calling [0x1705620,0x170574f)
at 0x1705762. Both FDEs checked in full, text file offset VA minus 4096.
The delimiter advances cursor +40 on mask members and separator. It clears
sequence +8 only at 0x17056af. End leaves the bracket unread. A minus advances
again at 0x1705803, digits enter 0x1700040 unconsumed. The second whitespace
scan and EOF path are redundant after successful delimiter dispatch on stable input.

Runtime logs: offline.log records raw instructions and sample projections.
Mode zero inputs give first flag and decimal bytes. Results give syntax tag,
0 for end, 30 for invalid type or 31/32 for minus/digit, consumed and new flag.
Mode one gives kind, payload, fill. Mode two selects end. Results give formatter
tag and payload (zeros if absent) then all 16 bytes, including inactive bytes.

## Implementation and comparison

At 0x1705834 the full kind 3 forwards the error pointer. Only the subsequent
integer comparisons truncate to 32 bits. Out-of-range integers preserve tag
1/2 via GOT 0x64e0910. Other values use tag 3 via 0x64e0900. Successful
item writes at 0x170589d match the three fields read at 0x16ef1ab..0x16ef1be
in ../array-buffer-growth/offline.log. End writes two bytes. Error writes
one byte and a pointer at +8. No mask or compiled identity claim.

Test results: Four Cargo tests passed. Opt 0 and 3 each passed 2056 routes
and 3642 slots against target immediates and branch projections, including
all token bytes, EOF, two fills and out-of-domain high tags as width controls.
Consumed bracket, cleared padding and substituted error pointer rejected.

## Results and limitations

No gate or registration. Syntax errors and type handling stop at helper
dispatch. Native formatting, position adjustment and allocation remain open.
Next reconstruct the numeric cursor and signed result at 0x1700040.
