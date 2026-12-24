# RE-012 #3927, dec24 wave 14: two lists copied out of small-or-large maps (2 FDEs, 1,769 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- No gate changes. The captured binary is parsed, never run.
- Result: every byte outside the relocation fields is equal over the complete `.eh_frame` FDE at each address. Both
  unwind records are equal.

| Key | #115 start | Bytes | Attribution | Compiled function |
| --- | --- | ---: | --- | --- |
| `active` | `0x5acbae0` | 774 | node-runtime, `rust-alloc` | `Vec<Ipv4Addr>::from_iter` of a filtered map iterator |
| `pairs` | `0x5b968e0` | 995 | node-runtime, `rust-alloc` | `Vec<([u8; 20], [u8; 20])>::from_iter` of a map iterator |

## Observed

- Both functions take an iterator with two shapes: a pair of ring-buffer slices, or a B-tree iterator whose step is a
  call (`0x5135900` for `active`, `0x513a0d0` for `pairs`).
- `active` skips entries whose flag byte is zero and copies the 4-byte key. `pairs` copies 20 + 20 bytes per entry.
- `pairs` reserves from the iterator's length before the first push. `active` starts with four elements, as `from_iter`
  does for an iterator with a lower bound of zero, which a filter gives.
- The step of the B-tree iterator is not inlined. The model gets that only if the map iterator's `next` has no
  `#[inline]`, because ThinLTO then imports it one level deeper with a lower size limit.

## Inferred, not established

- All type, field and function names are ours. The 4-byte key is written as `Ipv4Addr` and the 20-byte values as
  addresses; the code shows only their sizes. The word beside the flag is a `u64` stand-in.
- `users.rs` stands for other code that uses the same B-tree iterators. It keeps their step a separate function and is
  not credited.
- The functions are standard-library monomorphizations and give no first-party credit. Their component follows from
  their callers.
- Six codegen units are a build condition, not a finding about the original build.

## Checks

`verify.py` checks the target digest, that each window is one complete FDE, equality outside relocation fields, that
each direct call lands on an FDE start or in the PLT, that referents and destinations correspond one to one within a
window, and the address of `_rjem_sdallocx` and `_Unwind_Resume`. `--rebuild` makes two offline builds, each with an
empty `CARGO_HOME`, and requires the committed bodies. The unwind verdicts are in [offline.log](offline.log).
`--self-test` rejects one flipped bit at every byte outside the relocation fields plus six structural corruptions per
window.

`bodies.bin` keeps relocation fields zero. Their destinations in `records.json` are decoded from #115 operands, so
they are observations, not output of the build. The harness has no dependency.

    python3 research/work-items/RE-012-i3927-node-runtime-dec24-wave14/verify.py --rebuild --self-test
    python3 -m unittest tests.test_node_runtime_i3927_dec24_wave14_115
