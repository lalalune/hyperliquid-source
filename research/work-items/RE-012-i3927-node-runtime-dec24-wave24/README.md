# RE-012 #3927, dec24 wave 24: replica line writer (1 FDE, 1,397 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- No gate changes. The captured binary is parsed, never run.
- Result: `0x595a6b0` (node-runtime, first-party, 1,397 bytes) equals one compiled function outside the relocation
  fields, over its complete `.eh_frame` FDE. `tools/unwind_compare_115.py` gives `equal`.
- `RE-017-node115-replica-rotation-stem` describes the file name and the order of the writes. This packet adds the
  compiled form and the removal of older files.

## Observed

- The function does nothing if the liner at `+0x18` is absent. Otherwise it writes one line and flushes, on every call.
- `max(height - 1, 0) / 10000 * 10000` is the first height of a file. If it is above the stored one at `+0x68`, a new
  path is built from the directory at `+0`, the current UTC date and that height, and the liner is replaced.
- If the byte at `+0x70` is zero, older files are removed first. The parent directory of the new path is checked with
  `0x1500a60` and listed with `0x15021d0`; `0x15623e0` turns the names into numbered paths; the last path is dropped from
  the list; each remaining one goes to `0x1502b80`. Errors of the listing and of each removal are discarded.
- Before each removal the lazy value at `0x64f01c0` is forced. Its value is not used.
- The callers are `0x5a6e1e0` (open) and `0x5a8b130` (`RE-012-node115-crash-height-drain-match`).

## Method

- The stack slots decide what is written in the method and what in a helper. The error of the listing shares no slot with
  the objects around it, so the listing stands in the method itself; the removal loop is a helper.
- `fu::remove_file(&path).ok()` in the loop matches. `let _ = fu::remove_file(&path)` does not.
- The parent directory comes from the helper form of waves 22 and 23, with `parent` in place of `file_name`:

```rust
fn parent<P: AsRef<Path> + ?Sized>(path: &P) -> Option<&str> { path.as_ref().parent()?.to_str() }
parent(path).unwrap_or_else(|| path.as_ref())
```

## Inferred, not established

- That the source has this spelling, and all names, including that the byte at `+0x70` means "keep old files".
- Some choices do not change the code: dropping the last path in the method or in the helper gives the same body.
- That the paths are sorted, so that the dropped one is the newest. `0x15623e0` is not compared here.
- The bodies in `harness/base` are stand-ins and are not compared. The record type is one too: the harness prints a
  `Vec<u64>` where #115 passes the record to `0x50e2f80`.
- Three codegen units are used. Two give the same size; one, four and sixteen give other sizes.

## Checks

`verify.py` checks the target digest, the complete FDE, equality outside relocation fields, that each direct call lands
on an FDE start or in the PLT, that referents and destinations correspond one to one, and the address of
`_rjem_sdallocx` and `_Unwind_Resume`. `--rebuild` makes two offline builds, each with an empty `CARGO_HOME`, and
requires the committed body. `--self-test` rejects one flipped bit at every byte outside the relocation fields plus six
structural corruptions.
