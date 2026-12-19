# RE-002 #11389: drop_in_place::<Option<Backtrace>> 0x29f19b0 rebuilt from an anyhow 1.0.86 harness

- Component ID: `foundation`; dependency `rust-core` (core drop glue of the std type `Option<std::backtrace::Backtrace>`, instantiated by anyhow 1.0.86, a vendored crate)
- Target release and full SHA-256: Linux x86-64 hl-node 115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source / reference: project-authored harness (MIT) in `harness/`; anyhow 1.0.86 and tikv-jemallocator 0.6.0 through the vendored paths and lockfile of `RE-002-node115-anyhow-tryfromint/harness` (copied unchanged); rustc 1.95.0 (59807616e 2026-04-14)
- Claim status: observation (byte comparison of a complete FDE against an independently compiled body) plus stated inferences
- Scope: the unregistered complete FDE 0x29f19b0 (100 B) that `RE-002-node115-anyhow-tryfromint` found called from the unwind path of `Error::construct` and could not rebuild (360 B in its harness). Also an independent check of 0x2a018e0 and 0x2a01f70 (see Result), which `RE-002-node115-anyhow-tryfromint-drops` registered while this packet was built; they are not re-registered here.

## Question

In #115, `drop_in_place::<Option<Backtrace>>` at 0x29f19b0 is 100 bytes: it tests the `Option`/`Inner` tag, switches on the `LazyLock<Capture>` `Once` state, and calls the frame vector drop out of line. A single-error anyhow harness inlines the `BacktraceFrame` drop and gives 360 bytes. Which build gives the #115 body?

## Method

1. The harness creates anyhow errors from the seven E types that the #115 object_downcast TypeId constants name (lead run 4 note on #11389): `&str`, `String`, `fmt::Error`, `ParseIntError`, `TryFromIntError`, `io::Error`, `AddrParseError`, so the drop has several callers. Development builds at codegen-units 1, 2, 4, 8, 16 and 32; only **2 units** gives the 100-byte body, and `harness/Cargo.toml` pins 2.
2. `build.py --build` extracts `drop_in_place::<Option<Backtrace>>`, `anyhow::error::object_drop` and `object_drop_front` from the post-ThinLTO harness objects (15 bodies).
3. `build.py --match` compares every registered #115 window and every unregistered complete `.text` FDE of a compiled length. Every relocation field must resolve in the node: PLT32 to an FDE start or `.plt`, GOTPCREL to a `.got` slot whose `R_X86_64_RELATIVE` value is a function start, PC32 into a data section; each compiled callee resolves to one node address.

## Result

| Window | Bytes | Raw-equal | Relocation fields | Function |
| --- | ---: | ---: | ---: | --- |
| 0x29f19b0 | 100 | 80 | 5 | `core::ptr::drop_in_place::<Option<std::backtrace::Backtrace>>` (new window) |

Destinations: the frame vector drop at 0x2325e00 (registered `<Vec<T, A> as Drop>::drop`), `_rjem_sdallocx` 0x635de30 through slot 0x64df4a0, `core::panicking::panic_fmt` 0x1680e80 through slot 0x64df6b8. The PC32 message at 0x602708 begins `internal error: entered unreachable code: invalid Once state`, and the `Location` at 0x64450b8 has the `R_X86_64_RELATIVE` file pointer 0x442e47 = `/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sys/sync/once/futex.rs` (line 91, column 18): the rustc 1.95.0 `Once` state check of the inlined `LazyLock<Capture>` drop (`verify.py` data checks). Two clean rebuilds give the same `bodies.bin` ([offline.log](offline.log)).

Independent confirmation (not registered here): the same 2-unit build gives 141-byte `object_drop` and `object_drop_front` bodies for the zero-sized E types that are relocation-qualified against 0x2a018e0 and 0x2a01f70 with all destinations resolving (`verify.py`, `confirmed_other_packet_windows`). `RE-002-node115-anyhow-tryfromint-drops` reached the same two windows with one error type at 4 units. The 0x48-byte-box `object_drop` body of this harness (E = `&str`) is byte-identical to the hse2 candidate those rows had before (SHA-256 `38bb0d7a78e6...`).

Controls (`verify.py`): three one-byte mutations of the matched body (first, middle and last non-relocation byte) are rejected. The development builds at 1, 4, 8, 16 and 32 units gave no 100-byte body (360 bytes at 1 unit; no separate body in the harness objects at 4, 8, 16 and 32); they are not committed.

## Inferences

- The 100-byte form needs the `BacktraceFrame` drop to stay out of line, which here takes several ErrorImpl instantiations and two codegen units. This says nothing about the node's own codegen-unit setting.

## Unknowns and limitations

- Exception tables are not compared. No gate is requested.

## Reproduce

```sh
make fde-index
python3 research/work-items/RE-002-i11389-anyhow-backtrace-drop/build.py --build --match   # rustc 1.95.0, offline vendored sources
python3 research/work-items/RE-002-i11389-anyhow-backtrace-drop/verify.py                  # committed files + pinned binary only
```

`--build` writes to `work/i11389-anyhow-target`. Raw output: [offline.log](offline.log).

Next question: do the other anyhow ErrorVTables of #115 (the 34 object_downcast twins) have object_drop rows that this two-unit harness qualifies?
