# RE-012 #3921 position batch from two spans

Info API, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 7866cffb90d4575e315bbed634beef16c34b4cb6. Previously the two
producer calls were xrefs only. Independent MIT response_batch.rs
now projects the tag-2 iterator path through both producers to a
logical vector with capacity, ordered rows and first stop.

## Reproduce

Linux x86-64 from root. Versions, hashes and raw output in offline.log.
The compare function in grouped-flat/check.py builds local edition
2021 rlibs with rustc at opt 0 and 3. No Cargo changes. Only the
synthetic Rust driver runs. One mutation leaves zero unused.

    p=research/work-items/RE-012-position-integer-115
    python3 "$p/response-batch/check.py" | cmp - "$p/response-batch/offline.log"
    rustfmt --edition 2021 --check src/node115-position-integer/response_batch.rs "$p/response-batch/driver.rs"

make catalogue-check on this base returned stale README.md.

## Evidence

ELF VA, readelf -wf and objdump -dw -Mintel. Capstone decodes all
262 instructions of [0x2370ff0,0x23714de), 41 of the growth helper
and 486 of the producer. At 0x2371030 iterator tag 2 selects spans
+8/+16 and +24/+32. Exhaustion swaps in the second span. Each
step advances by 72. RDX takes the leading key, RCX points eight
bytes later. Call 0x2371089 skips producer tag 2, including invalid
keys with zero size. Exhaustion before any success returns (0,8,0).
Otherwise 0x2371151 requests 576 bytes. The first copy initializes
capacity 4 and length 1. At 0x23711eb the remaining iterator moves
to stack +80, including its captured context. The second loop
repeats both span steps and calls 0x2c7fd80 at 0x23712df.

At equality 0x2371394 passes additional 1, alignment 8 and stride
144 to [0x231e050,0x231e0de). The maximum of double capacity,
length plus one and minimum four reduces to doubling. The stores at
0x23713be onward copy 144 bytes at 16 times nine times length,
then increment length. The result header is returned at 0x2371451.

## Implementation and comparison

The Python oracle reads instruction operands for both strides,
key displacement, position fields, initial capacity and skip tags.
It processes contiguous synthetic input independently of every split,
uses a closed-form capacity and reuses the linear candidate oracle.
Both builds agree on 1470 batches including 232 empty, 624 stops,
and 68 growing to capacity 64. Compared name byte, tag, divisor,
adjustment and quantity bits, range, candidate bits or zero for
absence (hits are strictly positive), order and logical capacity.
Nine mutations detected including swapped spans (544 differences)
and bypassed tag-zero word (208). Inputs include repeated assets,
zero-size invalid rows and competing stops.

## Results and limitations

Requires stable context, pure pre-resolved helper inputs for nonzero
rows, returning diagnostics and successful allocation. Producer stops
are projection boundaries. Native addresses, padding, allocation
failure, byte matching, masks, registration and gates excluded.
Next resolve the alternative iterator at 0x238ddb0.
