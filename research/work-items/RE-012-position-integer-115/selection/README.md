# RE-012 #3921 position view selection before the integer prefix

Info API, Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working base 69b900af4ee7baf89b1ca9eebf36d65f99265f65.
Independent MIT src/node115-position-integer/selection.rs takes resolved
views, stable arrays and a normally returned lookup word. Previously lib.rs
started with a supplied mark and nonzero size.

## Reproduce

From root run `python3 research/work-items/RE-012-position-integer-115/selection/check.py`
and compare stdout to offline.log. Direct rustc, no dependencies or Cargo.
Tool versions, target and source hashes, GNU objdump -dw -Mintel linked VAs,
input and output hashes and first mutation differences are in the log.
Only synthetic Rust runs.

## Evidence

Calls 0x2371089 and 0x23712df enter FDE [0x2c7fd80,0x2c80666)
(../margin/offline.log). RCX+16 zero immediately writes qword 2 at output
and returns. Otherwise a nonzero selector byte clears R12 and chooses
context +16. Zero takes context +8 and loads R12 from selector +8.
Both null R12 cases use the direct view. R12 nonzero with input tag zero
calls 0x2db67b0 then 0x24226c0 and takes [RAX] before bounds checking.
Assume the saved quotient remains stable through those calls. Other tags
clear EBP. The grouped path checks +0x1340, indexes +0x1338 with stride
0x510, and after 0x44e0810 writes 1 to stack +0x70 and RBP to +0x110.
Direct stores zero to +0x70. The loads at 0x2c7ff26/2b supply RSI and R8.

The 0x2c7fe22 reciprocal M satisfies 10000 M = 2^75 + 432. For any u64 x,
432 x < 2^75, so the excess in x M / 2^75 is below 1/10000 and cannot
advance the floor. Subtracting 10000 times the quotient gives the row
index. R14+0x158 bounds it before +0x150 base, stride 96 and offset 32.

## Results and limitations

480/480 observations agree at opt levels 0 and 3 against high-product
and byte-offset relations. Five compiled corruptions fail on 144, 204,
216, 24 and 180 inputs. Bounds are stops at 0x2c80041 and 0x2c805d8.
Pointer validity, lookup effects, unwind, native ABI and downstream sign
validation remain outside this slice. No byte comparison, mask, registration
or gate. Next connect the selected word and product to the candidate helper.
