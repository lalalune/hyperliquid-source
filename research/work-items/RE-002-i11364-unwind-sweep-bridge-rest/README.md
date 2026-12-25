# RE-002 #11364, RE-011 #3917: unwind records of matched bridge functions, and two texts

Target: node #115 only (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`), read as data, never run.

The functions in `steps.tsv` have a registered matched body. The bridge-storage sweep already has a verdict for thirteen of them;
here each was compiled again from the packet named in the second column, and code, record and constants come from one object file. All thirteen are
`equal`. That is new for 0x3b2c7e0, which was `padding`: it had the last record of its object, which LLVM pads to 8 bytes and not
to 4. With one unrelated function after it (`after.rs`, not in #115) the record is equal and the code unchanged.
`results.tsv` is read by `tools/unwind_registry.py`. 0x292d8d0 is only here for its text.

Texts: 0x450630 `enum UsdcRouting` (read by 0x292d8d0) and 0x93eb06 `destination` (read by 0x5afe850) are string constants
that the compiler wrote; `texts.json` names the operand that leads to each. `routing/` is a small crate that derives the reader of
`UsdcRouting`, because the registered build of 0x292d8d0 has another type name.

Limit: 0x5afce10, 0x5afe850 and 0x5afe9a0 are still registered from an rmp-serde 1.3.0 with one added `inline(never)`
mark, and that build is the one compared here. This packet does not make those bodies count as unedited.

    python3 -B verify.py --check
    python3 -B verify.py --self-test
    python3 -B verify.py --objects DIR...   # objects of the builds in steps.tsv
