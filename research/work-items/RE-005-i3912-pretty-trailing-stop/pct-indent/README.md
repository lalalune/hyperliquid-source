# RE-005 #3912 · Does indentation leave the right length for pct and the closing brace?

Action-wire, Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference and source revision 14d534a833698b56c584e9e13c5a01e25bcde84c.
Static comparison of the parent's independent driver.rs with the writer
called at ELF VA 0x36b1558. All offsets below are decimal from the
0x46d4190 FDE, ending at 0x46d4bfb exclusive.

## Observations and inference

The previous pct-transfer check assumed r12 held the current length at
+1080. This replay compares both ways to get there and the corresponding
closing loop. At +971 the key path skips indentation when the slice is
empty. At +1333 the closing path also skips it for zero remaining depth.
The linked build starts this latter test three bytes earlier and has
five bytes of padding instead of two. Both resume at +1360.

For positive repetition count D in rbx, width W in r13 and valid length
L in r12, the identical loop structure gives an induction step. Unsigned
W > capacity - L calls 0x43bd910 with (Vec, L, W, 1, 1), reloads length
and rejoins at loop +11. Both paths load the current buffer there,
including after relocation. They copy W bytes from rbp to buffer + L
through the memcpy GLOB_DAT binding at 0x64df508, then commit L + W
both to r12 and to Vec +16 before decrementing D. With returning reserve
preserving length and providing space, and valid nonoverlapping storage,
the backedge thus restores the invariant. A final exact fit skips reserve
inside the loop but takes the next full-buffer edge at +1086 or +1435.
Both exits read capacity again. No pre-growth capacity survives into
the quote comparison. Empty indentation retains the preceding LF length.

## Reproduction and results

From repository root use the parent's locked offline ThinLTO build as
in ../asset-decimal with rustc 1.95.0 (59807616e), Python 3.12.3,
Capstone 5.0.7 and pyelftools 0.33. This run reused those two linked
outputs and replayed ../pct-transfer against its saved log.

```sh
d=research/work-items/RE-005-i3912-pretty-trailing-stop
bash "$d/build.sh" work/i3912fresh
CARGO_TARGET_DIR=$PWD/work/i3912fresh/deps bash "$d/build.sh" work/i3912repeat
q=$d/pct-indent
PYTHONPATH=work/esc-libs python3 -B "$q/replay.py" work/i3912fresh work/i3912repeat | diff -u "$q/offline.log" -
```

Both builds agree. Each of [1008,1080) and [1360,1432) matches 68/72
raw and 68/68 outside its sole direct call rel32 at loop +62.
The log preserves both instruction streams, FDEs and 18 rejected
single-bit edits. Parent bindings check the reserve symbol and memcpy
slot independently. No claim about allocator failure, invalid inputs,
unwind, external memcpy implementation or whole-binary identity.
This resolves a loop invariant only. The 2667 versus 2670 byte mismatch
remains. No new window or gate. Next check the intervening value writes
and their out-of-line growth paths.
