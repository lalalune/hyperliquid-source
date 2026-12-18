# RE-008 · #3926 · What do the two server formatting calls share?

Linux x86-64 node #115, ELF VAs in `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference e63905d80d. Consensus callers, one Rust alloc specialization in
two disjoint target extents. Zero first-party byte credit. No gate change.

## Evidence

Both caller FDEs load a Location for `node/src/consensus/server.rs` at
217:45. This attributes the enclosing code. It does not assign a source
line to either format expression. The last 50 bytes before each call
construct a two-word argument with a stack pointer and the same callback
at 0x2600610, then pass a result pointer in rdi and argument pointer in rsi.
The [offline log](offline.log) includes those bytes and both direct E8 edges.

| Caller FDE (exclusive end) | Location LEA | Call | Value / argument / result offsets from rsp |
|---|---|---|---|
| 0x2af0660..0x2af45e1 | 0x2af22b9 | 0x2af388d | 0x20c0 / 0x2510 / 0x5f0 |
| 0x2cbbbe0..0x2cbfc3f | 0x2cbd98c | 0x2cbeeeb | 0x608 / 0x2170 / 0x6a0 |

The preceding 70 bytes show what these calls render. Both store rax on
the stack and pair a pointer to it with the formatter from GOT 0x64dfc28
(RELATIVE to 0x1457050). Both wrap this argument in the same inner
template at 0x43bcbc, a length byte of 37, the text
`failed to validate hardfork version: ` and the bytes c000. That pair
becomes the value passed to the outer callback. The diagnostic alone
does not establish the version check or the server response.

Each helper tests bit zero of the second argument. A clear bit leads to
the format_inner tail jump with template 0x43b857. The other arm shifts
the word right by one for a length. Zero yields an empty string with
pointer 1. Nonzero goes through allocation and copying, with alignment 1
on allocation failure. The aligned stack arguments at these two sites
select the clear-bit arm. The [probe](render.rs) models the specialization
by keeping the formatting call out of line and using a single Display
argument. The concrete displayed type and original expression remain open.

| Target FDE | Raw equal | Outside RELA | After placement |
|---|---:|---:|---:|
| 0x2a5dc30..0x2a5dca8 | 96/120 | 96/96 | 120/120 |
| 0x2b7b7a0..0x2b7b818 | 98/120 | 96/96 | 120/120 |

[Records](census.json) refer to the same unmodified [STT_FUNC](bodies.bin)
at offset zero. Each prediction uses its own target VA. Only the two PC32
template fields and four GOTPCREL fields are excluded in column three.
The checker applies S + A − P with addend −4 to a copy, checks the
destinations independently in the target and compares every placed byte.
It verifies the RELATIVE bindings for format_inner, malloc and handle_error,
the GLOB_DAT import for memcpy, and the two template bytes. The CIE is
identical. The FDE comparison covers range, augmentation and CFI excluding
trailing zero padding. Neither FDE has an LSDA.

Changing the template from `{}` to `x{}` leaves all 120 object bytes
unchanged but changes the referenced bytes from c000 to 0178c000.
This rejects a false match even with identical instructions. Both target
comparisons reject truncation, extension and a one-bit change to each
byte, including the displacement fields.

## Reproduce

Run from the checkout root on Linux x86-64 with Rust and Cargo 1.95.0,
Python 3.12 and pyelftools 0.33. [Build commands](build.sh) use the locked
Links harness for tikv-jemallocator, offline, ThinLTO, opt-level 3,
overflow checks and one codegen unit. Two object builds must agree on
the symbol, body, relocation records, literal and unwind evidence.
No probe, captured binary or runtime service runs.

```sh
d=research/work-items/RE-008-node115-server-render
(cd "$d" && sha256sum -c MANIFEST.sha256)
bash "$d/build.sh" >work/server-render.log
cmp "$d/offline.log" work/server-render.log
```

The placements test proposed addresses. Full caller bodies, helper
implementations, runtime memcpy selection, callback vtable and whole-ELF
identity remain open. Which validation result reaches the formatter at
0x1457050 on each path?
