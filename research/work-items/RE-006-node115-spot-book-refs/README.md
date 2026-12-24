# RE-006-node115-spot-book-refs: does independent Rust reproduce the stored spot book collector `0x2360700`?

- Component ID: `orderbook` (issue #3915, listed there under near misses)
- Target: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `cd6849831`
- Claim status: observation for bytes, boundaries and destinations; inference for all names.
- Static comparison only. Neither the node nor the compiled Rust was run. No gate is requested.

## Result

| Node function | Bytes | Raw equal | Relocated | Other differences |
| --- | ---: | ---: | ---: | ---: |
| `0x2360700..0x2360833` (complete FDE) | 307 | 275 | 32 (8 fields) | 0 |

One window is registered. `tests/test_orderbook_fde_rebuild_115.py` required that nothing covers this address, because
the candidate of that time did not match; it now allows this complete match only. All eight relocated fields reach the expected object in the node.

## Prior work

- [RE-006-node115-orderbook-fde-rebuild](../RE-006-node115-orderbook-fde-rebuild/README.md) localized the
  function and left it at 315 bytes with 45 changed lines.
- [RE-004-node115-pdi-collectors](../RE-004-node115-pdi-collectors/README.md) then found the missing compiler
  fact (below), reached 307 bytes, and interpreted the function on 3,124 inputs. **That match is theirs.** It was
  an assets packet and registered no window for this order-book function.

New here: a rebuild from one small file without the jemalloc crate, on another host. It gives the same 307 bytes
as `books.bin` of that packet (SHA-256 `addb8bf6…a1cf4`). Also new: the resolved destinations and the window.

## What the function does

The argument is a mapped slice iterator, `{begin, end, &books}`, by reference. For each stored `usize` index `i`
the result holds `(i, &books[i])`, 16 bytes; a book has 0x120 bytes. Order and repetitions are kept. An index past
the end panics at `l1/src/books.rs:14:16`, and the landing pad frees the vector. The caller is `0x2bb33a0`.

## Relocated fields

| Offset | Compiled symbol | Node slot or address | Destination |
| ---: | --- | --- | --- |
| 61, 269 | `alloc::raw_vec::handle_error` | `0x64df498` | `0x141e264` |
| 95 | `_rjem_malloc` | `0x64df480` | `0x6355830` |
| 117 | `_rjem_mallocx` | `0x64df590` | `0x63577f0` |
| 243 | panic location | `0x6437528` | `l1/src/books.rs:14:16` |
| 252 | `core::panicking::panic_bounds_check` | `0x64df620` | `0x1680cbf` |
| 295 | `_rjem_sdallocx` | `0x64df4a0` | `0x635de30` |
| 303 | `_Unwind_Resume` | `0x63f0a50` | PLT entry of `_Unwind_Resume` |

`verify.py` reads each destination from the node. The function names are those of the compiled symbols; the bodies
at the destinations are not compared here.

## Build devices

They reproduce the bytes and are not claims about the node source.

- The allocator tells LLVM that a returned pointer is null or aligned as requested, which `GlobalAlloc` guarantees.
  Without it (`--cfg plain`) the function has 315 bytes. **This does not show how the node's allocator is written:**
  the same line in the fde-rebuild harness breaks its matching windows `0x55c7b00` and `0x55c7e10` (34 bytes each).
- `copy_indices` is a second collector. Without one the standard library's allocation code is inlined early
  (282 bytes).
- `collect_pairs` is exported. As a private function it does not return the result pointer in `rax` (304 bytes).

## Reproduce

From the repository root, with rustc 1.95.0, its `x86_64-unknown-linux-gnu` library, and Python 3.10 or later:

```sh
python3 -B research/work-items/RE-006-node115-spot-book-refs/verify.py --rebuild
python3 -B -m unittest tests.test_orderbook_spot_book_refs_115 -v
(cd research/work-items/RE-006-node115-spot-book-refs && sha256sum -c MANIFEST.sha256)
```

Observed output, on macOS 27.3.1 arm64 cross-compiling and in a Linux x86-64 container: [offline.log](offline.log). The build runs no
linker (`true` stands in for it) and reads the ThinLTO object. The test module rejects a changed byte, a wrong
target digest, a wrong callee, a wrong panic location and a dropped relocation.

## Limits

Unwind records and the exception table are not compared here. Names and types are inferences. The component gates stay
as they are. Next question: what `0x2bb33a0` does with the pairs.
