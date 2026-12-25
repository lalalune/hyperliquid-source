# RE-012 #3927, dec24 wave 23: numbers of the visor time-lock files (1 FDE, 1,026 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- No gate changes. The captured binary is parsed, never run.
- Result: `0x5961a30` (node-runtime, 1,026 bytes) equals one compiled function outside the relocation fields, over its
  complete `.eh_frame` FDE. `tools/unwind_compare_115.py` gives `equal`.
- Dependency tag `rust-alloc`: the function is the in-place `Vec::from_iter` of `alloc`, with the closure of the node
  inlined. `RE-001-node115-time-lock-files` describes its behaviour; this packet adds the compiled form.

## Observed

- For each path the function takes the last component, removes a suffix and parses a `u64`. Numbers are written over the
  buffer of the paths. A name without the suffix is skipped.
- A name with the suffix that is not a number is reported with `skipping bad file `, the path and the error, at
  `node/src/visor_time_lock.rs`, line 233, column 36, and then skipped. The report goes to `0x150b310`.
- If the path has no normal last component, or the component is not UTF-8, the whole path is used.
- The callers are `0x5a35f50` (two calls) and `0x5a69e60`. Both are open.

## Method

- The result of `parse` is kept in memory across the report and read again after it. `inspect_err(..).ok()` gives that;
  the `match` and `if let` forms tried gave other sizes.
- The name helper is the same as in wave 22. There, one spelling was found that matches. Here about 160 forms were tried,
  and the one below matches this function and also `0x595b520` of wave 22 when it replaces the spelling used there
  (measured on the scratch version of that harness):

```rust
fn last_component<P: AsRef<Path> + ?Sized>(path: &P) -> Option<&str> { path.as_ref().file_name()?.to_str() }
last_component(path).unwrap_or_else(|| path.as_ref())
```

  In both functions the fallback then keeps its own block until after inlining, and the UTF-8 result stays a branch.

## Inferred, not established

- That the source has this spelling, and all names. One helper that matches two functions is better evidence than the
  form in wave 22, but not proof.
- The bodies in `harness/base` are stand-ins and are not compared. The report takes 24 zero bytes: an optional pair of
  words and six flags with a default of their own. Their meaning is not claimed.
- Two codegen units are used. With one unit the function is inlined; with three or sixteen its loop is a separate
  function.

## Checks

`verify.py` checks the target digest, the complete FDE, equality outside relocation fields, that each direct call lands
on an FDE start or in the PLT, that referents and destinations correspond one to one, and the address of
`_rjem_sdallocx` and `_Unwind_Resume`. `--rebuild` makes two offline builds, each with an empty `CARGO_HOME`, and
requires the committed body. `--self-test` rejects one flipped bit at every byte outside the relocation fields plus six
structural corruptions.
