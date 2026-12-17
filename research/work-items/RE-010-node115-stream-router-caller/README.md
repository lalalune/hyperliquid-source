# RE-010 · Stream router caller 0x27048a0: partial rebuild probe

**Superseded.** [RE-010-node115-stream-action-caller](../RE-010-node115-stream-action-caller/README.md)
reproduces this FDE (0x27048a0..0x2704e4f) byte for byte after relocation
placement and holds the registered window. This partial probe is kept only
as negative evidence: none of its source forms reach the target frame.

Issue #3924, action-dispatch. Static Linux x86-64 node #115 only.
`artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are linked VAs.

## Question

FDE 0x27048a0..0x2704e4f (1,455 B) is one of the two direct callers of
the central router 0x2bda7c0 that have no byte window yet. The
[semantic packet](../RE-010-node115-router-callers/README.md) describes
its behaviour. Can a Rust body built like the
[wrapped caller match](../RE-010-node115-wrapped-action-caller/README.md)
reproduce it?

Not yet. This packet **narrows** the function. It is not a byte match and
registers no window.

## Observations (target bytes)

* The FDE is a `vec::IntoIter<T>::fold` monomorph used by `Vec::extend`:
  rdi is the iterator (ptr +8, end +0x18, dropped by 0x28291e0), rsi
  holds the length pointer, local length, output buffer and the exchange
  pointer at +0x18. The input stride is 0x148 and the output stride 0x168.
* Input row: byte +0 is tested with `test r13b, 1` (0x2704a74) before the
  deadline at +8 is compared. The action is copied from +0x10 (0xf0
  bytes), 16 bytes from +0x100, the user from +0x110 (20 bytes), a byte
  at +0x124 goes to both converters and +0x125 is compared with 1 before
  the router call. The 32 bytes at +0x126 and the padding word at +0x146
  are copied to the stack.
* Output row: one 0x130-byte memcpy of action, converted reply (+0xf0)
  and user (+0x118). Then 16 bytes at +0x130, a byte at +0x140 and 32
  bytes at +0x141 are stored directly. The stack frame is 0x3f8.
* The clock check at 0x2704a7e..0x2704b24 is the chrono day count of
  the packed date at exchange +0x60, times 86,400, plus seconds at +0x64,
  times 1,000, plus nanoseconds at +0x68 divided by 10^6, clamped at 0.
  It contains no overflow checks.
* The Ok reply slot is passed by address to 0x36aec00 through the GOT
  and nothing is dropped afterwards. Error replies are copied, converted
  by 0x25f77a0 and dropped by the out-of-line call to 0x2df6730.

## Probe

[main.rs](main.rs), [types.rs](types.rs), [user.rs](user.rs) and
[other.rs](other.rs) start from the sources of the wrapped caller packet
and build with its harness (indexmap 2.10.0, same flags).
`Exchange::stream` is
`out.extend(rows.into_iter().map(|row| self.process(row)))`.
[probe.py](probe.py) compiles the sources twice with rustc 1.95.0,
compares the fold with the #115 FDE and rebuilds every
[variant](variants.json) as an edit of the committed sources.

Metrics come from Capstone listings. Call targets, in-body branch
targets and RIP displacements are normalized. `unmatched` counts
instructions outside equal diff runs. `unmatched_registers_masked` also
replaces register names. Stack offsets stay visible in both.

| Build | Bytes | Instructions | Frame | Unmatched | Registers masked |
| --- | ---: | ---: | ---: | ---: | ---: |
| #115 target | 1,455 | 299 | 0x3f8 | - | - |
| committed probe | 1,475 | 299 | 0x418 | 202 | 143 |

All values are in [probe.json](probe.json) and [offline.log](offline.log).

## Inferences (layout hypotheses, checked by rustc const asserts)

* The deadline flag behaves like a bool next to a `u64`, not like the tag
  of `Option<u64>`: variant `option_deadline` has no byte low-bit test
  (`low_bit_tests` 0, against 1 in the target and the probe).
* `kind` is a bool or another byte with a niche. With `u8` rustc moves the
  context to 0x124 (variant `u8_kind` fails the layout assert).
* The first byte of the action has more invalid values than the tag of
  the converted reply. Otherwise rustc places the reply first in the
  receipt (variant `action_without_niche` fails the layout assert).
* The 16 bytes at row +0x100 behave like `(u64, u64)`. As `[u64; 2]` the
  frame grows to 0x4d8 and the body to 1,514 B (variant `array_meta`).
* `convert_ok` receives the success by reference and `Success` has no drop
  glue. By value, the reply is copied first (`success_by_value`, 1,595 B).
* `ActionError` has enough owning variants to keep its drop glue out of
  line (`inline_error_drop` inlines it, 1,511 B).

Names, field types and the source structure are ours. Other types could
produce the same offsets.

## Unknowns and residue

* Frame 0x418 against 0x3f8. The probe keeps separate stack copies of the
  user for the output, the router argument and the usage key. The target
  uses one slot for the output and the key ([rsp+0x20]). It re-reads the
  router user from the row after the action memcpy ([rbx+0x110]), so it
  keeps the current row pointer in rbx and spills the next one.
* The target loads every scalar field before the action memcpy and copies
  the context payload together with the trailing padding of the row. The
  probe copies the action first and the payload without padding.
* Scheduling of the chrono arithmetic and of the key copy around the hash
  call differs. The target tests the sequence tag with
  `cmp dword [r15], 1`; the probe uses a byte compare.
* Five more forms leave the frame at 0x418 (offline.log): `process_inline_hint`
  (`#[inline]`, same body as the probe), `receipt_user_from_key` (same
  body), `row_user_as_key` and `row_user_as_key_receipt_user` (user typed
  as the usage key so the key is a plain copy, 203 and 207 unmatched). So
  the separate output and key copies do not come from the `UsageKey(user.0)`
  wrapper. `process_outlined` (no inline attribute) leaves `process` out of
  the fold (258 B, frame 0x2d8), but the target has it inlined.
* No source form tried (variants.json, offline.log) closes these. The
  remaining differences point at how the row is moved into the closure,
  not at layouts.

## Evidence

Change types: non-ui. No captured binary was executed. Reproduce from
the repository root with Python 3.12, Capstone, rustc 1.95.0 and the
wrapped caller harness dependencies (`cargo fetch --locked` in its
harness once):

~~~sh
p=research/work-items/RE-010-node115-stream-router-caller
python3 -B "$p/probe.py"            # check committed results, no rustc
python3 -B "$p/probe.py" --rebuild  # rebuild probe and all variants
python3 -B -m unittest -v tests.test_action_dispatch_stream_caller_probe_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~
