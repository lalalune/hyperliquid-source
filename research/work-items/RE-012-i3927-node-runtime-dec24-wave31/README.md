# RE-012 #3927, dec24 wave 31: record made from two tables after they are written (1 FDE, 970 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- No gate changes. The captured binary is parsed, never run.
- Result: `0x5a6d390` (node-runtime, 970 bytes) equals one compiled function outside the relocation fields, over its
  complete `.eh_frame` FDE. `tools/unwind_compare_115.py` gives `equal`.

## Observed

- Arguments: a start value by pointer, a pair of tables (0x60 bytes) by pointer, a byte and one more word that is passed on.
- The start value holds a string at `+0`, a string and a word at `+0x18`, a word at `+0x38` and 32 bytes at `+0x60`.
  The 32 bytes at `+0x40` are not read here.
- The tables are two values, each a `VecDeque` or a `BTreeMap`, and 32 plain bytes. They are cloned: both maps by `0x521b8a0`,
  the deques by `0x58318f0` and `0x5856030`.
- The clone goes to `0x56471b0` through the GOT, with the byte, the word from `+0x38` and the last argument. Its result has
  0x48 bytes and a byte tag. Tag 0x44 needs no drop; any other goes to `0x5a4b050`. The error is not reported here.
- The first string, the tables and the 32 bytes from `+0x60` go into a new allocation of 0xb0 bytes with two counters of 1,
  as `Arc` makes it. The word from `+0x38` is its last field. The function returns the second string, its word and the pointer.
- If that allocation fails, `0x5a50710` drops the content. It distinguishes the tables, two vectors of 72-byte items and a
  box of 0x1830 bytes.

## What the bytes required

- Each table is a struct of its own with a derived `Clone`; this gives the copies through temporaries.
- The `Arc` is finished before the result struct is started, so that both failure paths share one cleanup with a flag.
- The content is made first and passed by value to a small function that calls `Arc::new`.
- The error is moved out of the result and dropped, and dropping it cannot unwind. With an error that may unwind (a boxed
  trait object in the stand-in), the address of the 32 bytes is taken later.
- The two vectors are a struct with a second user in the same unit. Then the drop code of the content is too large to be
  inlined into its owner, and the function calls it directly.

## Inferred, not established

- All names and the spelling. A helper that takes the result together with the other parts compiles to the same body.
- That `0x56471b0` writes the tables somewhere, that `+0x38` is a height and that the 32 bytes at `+0x60` are a hash.
- The item types, the error's variants and the unused variants are stand-ins. The bodies of the callees are not compared.
- The functions named `more`, `show`, `give` and `keep` only stand in for other users of the types. Sixteen codegen units are used.

## Checks

`verify.py` checks the target digest, the complete FDE, equality outside relocation fields, that each direct call lands
on an FDE start or in the PLT, that referents and destinations correspond one to one, and the address of
`_rjem_sdallocx` and `_Unwind_Resume`. `--rebuild` makes two offline builds, each with an empty `CARGO_HOME`, and
requires the committed body. `--self-test` rejects one flipped bit at every byte outside the relocation fields plus six
structural corruptions.
