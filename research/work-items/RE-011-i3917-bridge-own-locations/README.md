# RE-011 #3917: the fifteen panic Locations in first-party files that matched bridge functions load

Target: node #115 only (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`), read as data, never run.

File, line and column of a Location were read from #115 and used to place the statement; so the position itself is not a
finding. What the build shows: with the statement at that place, the function that is registered as matched still
compiles to the code of #115, and the operand at the listed offset leads to a Location with that file, line and column.
`sources.py` holds the source of each case and the operands (`SITES`); lines above a statement are empty filler.

In 0x154d390 the compiler wrote one Location of std's `sync/once.rs` 219:20 where #115 has two equal copies (0x63fe278,
0x63fdad0); both have the compiled content. Four of the eleven
unwind records (0x155cd10, 0x44d6680, 0x44d7f10, 0x44d83f0) are `padding`: only the zero bytes at their end differ. The `agent` case has one
unrelated function after 0x4526e40, so that its record is not the last of its object; with it the record is equal.

All fifteen objects already have a data window. New data windows: the path texts at 0x43e33a, 0x43e34c and 0x44d4c1.

    python3 -B verify.py --check
    python3 -B verify.py --self-test
    python3 -B verify.py --sources          # the statement at every line and column
    bash build.sh OUT                       # compile the eight cases; then:
    python3 -B verify.py --objects OUT
