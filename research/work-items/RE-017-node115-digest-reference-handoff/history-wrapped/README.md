# RE-009 #3923 ABCI mixed history drain with wrapped rows

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on bba91c66ecfeb1b2a829b5ec8fe575998a6c74ff. Static ELF virtual addresses.

## Reproduce

Repository root with work/ present, Python 3.12.3 with assertions,
Capstone 5.0.7, binutils 2.42 and rustc 1.95.0. Only the local
System-backed Rust probe runs. No Cargo dependencies.

    set -eo pipefail
    q=research/work-items/RE-017-node115-digest-reference-handoff/history-wrapped
    rustfmt --edition 2021 --check "$q/ring.rs"
    python3 -B "$q/check.py" | diff -u "$q/results.log" -

## Evidence

Change types: non-ui

Proof of change: ../history-drain-loop stopped at the argument to
0x585c6e0. Its four callers at 0x5252bc0, 0x52546f0, 0x51c0b00 and
0x51c0e20 call that helper at +0xde before releasing the outer
allocation. The replay inserts a callback at the checked argument in
memory. It uses the same outer tree and prefix model through 90 rows.
Each capacity-three queue now spans zero to three elements with all
three heads. Rust advances the head by pushing and popping dummy rows
and checks the first slice length. Zero-capacity queues remain empty.

Runtime logs: results.log contains source and stdout hashes, ordered
size hashes by cut, the 89/44 example, FDE lengths, body hashes and
visited instructions of both newly followed callees. The parent packet
records caller bytes and outer iterator evidence.

## Implementation and comparison

At 0x585c713 unsigned subtraction selects the wrapped case when
length exceeds capacity minus head. Calls at 0x585c75d and 0x585c78d
visit offset 32 of successive 96-byte rows in suffix then prefix
order. For index 56 the physical order is 2,0,1. Inside 0x57db080
the first flat release scales by 104 and the second by 96. Zero
second capacity returns at 0x57db1cc, otherwise 0x57db190 tail jumps
through the same slot 0x64df4a0. Synthetic pointer, size and zero flags
are checked before comparing sizes to Rust. No byte masks.

Test results: two optimized Rust builds agree. All four paths match
74 cuts and 10,870 ordered release sizes each. Eleven bit flips fail
on the two full wrapped queue fixtures taken together. Index 56 alone
missed the first stride mutation because its first slice has one row.
Index 51 exercises that stride. Both earlier cursor and drain logs
replayed unchanged. make doctor passed. make verify stopped at the
unrelated tools/gas_auction_price.py packet digest mismatch.

## Results and limitations

No unwind execution, original type proof, nested tree inside a ring
row, allocator implementation or whole ELF claim. Frames and return
register restoration are modeled. Pointers are checked only in the
static model. No new registration or gate. Next compare both complete
compiled Rust helpers on the same queue states.
