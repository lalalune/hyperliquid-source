# RE-009 #3910 JoinError payload disposal

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static evidence only. The captured ELF was read as data.

## What decides the two calls?

The transfers at **`0x29b08d7` and `0x2c7f777` remain dynamic**. On a normal
return from error formatting, either one requires both a non-null payload
and a non-null destructor in slot zero of its metadata. The three qwords
presented in RSI are task ID, payload pointer and metadata pointer.
The error label arrives separately in RDI. A successful join and a pending
join bypass both wrappers.

| Outcome arriving at a wrapper | Slot-zero call after formatting | Subsequent disposal |
| --- | --- | --- |
| Ordinary cancellation | None. The data pointer is null. | No payload allocation to release. |
| Standard borrowed panic text via `0x64c3e20` | None. The data pointer is present and the slot is zero. | Release the 16-byte box, alignment 8. |
| Standard owned panic text via `0x64c4120` | `0x5c74660` | That callback releases an inner allocation if capacity is nonzero. The wrapper releases the 24-byte box, alignment 8. |
| Any other panic | Depends on the supplied metadata. | Size zero skips deallocation independently of the destructor test. |

A cancellation request alone cannot determine the first row. A panic
while dropping the cancelled future supplies a caught payload to the same
output constructor. The two text descriptors establish conditional outcomes.
They do not bound arbitrary user payloads or every representation of a
given type.

## Five direct callers

The verifier searches `.text` for direct E8/E9 references to the two
wrappers, checks instruction boundaries in the containing FDE and recovers
the following paths. The first four calls target `0x29b0880`. The last
targets `0x2c7f720`. These extra callers help identify shared code without
extending Storage ownership.

| Caller | Blocking spawn | Task table | Worker | Join poll | Table +24 | Wrapper call |
| --- | --- | --- | --- | --- | --- | --- |
| `0x2a0acc0` | `0x2b3daa0` | `0x64494c0` | `0x2698000` | `0x2e4a980` | `0x2b16880` | `0x2a0b07b` |
| `0x2a191e0` | `0x2b3ddb0` | `0x6449510` | `0x2698f40` | `0x2e4b3d0` | `0x2b16f30` | `0x2a19436` |
| `0x2a225c0` | `0x2b3a8c0` | `0x644a1e0` | `0x29c87b0` | `0x2e4af00` | `0x2b15a80` | `0x2a22ba5` |
| `0x2a2a0e0` | `0x2b3c190` | `0x6449ab0` | `0x29c1ee0` | `0x2e4ac30` | `0x2b14fd0` | `0x2a2a73e` |
| `0x2c7fa40` | `0x2b3c9d0` | `0x6449b00` | `0x1535fd0` | `0x2e4adb0` | `0x2b15630` | `0x2c7fbf3` |

The spawn functions store their table at stack +0x90 and copy from stack
+0x80 into the allocated task. The later join uses the table at header +16.
The raw poll is entry zero and shutdown is entry six. The read callback
at entry three receives a pending result buffer. On the ready path it
checks the old stage for tag 1 and writes the consumed stage tag 2.

The range, point and next two callers recognize pending/error pairs
`2/1`, `4/3`, `0x27/0x26` and `0x8000000000000004/0x8000000000000003`.
For the shell wait, a zero ready byte and a nonzero ID select the error
path. The static byte-origin check follows all 24 bytes from the delivered
result at output +8 into the wrapper argument on both fast and slow handle
release. It includes the overlapping dword stores at `0x2a2a720` and
`0x2a2a727`. Shifting one source byte breaks that proof. Each slow release
crosses a call through table +32, so the checker discards volatile register
origins at calls.

## Exception paths

The worker unwind path follows its protected direct call through the LSDA
landing pad to `0x5bb19f0`. For the native Rust exception class and local
marker, that function extracts offsets 40 and 48, releases the 56-byte
exception allocation and returns the pair in RAX and RDX. The raw task
catch stores this pair after the task ID in the finished result. The
shutdown path instead clears EAX just before the common stores if dropping
the old future succeeded. Its exception path bypasses that clear and
supplies the caught pair.

| Worker | Worker catch call | Normal cancellation clear | Cancellation catch call | Local drop if publishing fails |
| --- | --- | --- | --- | --- |
| `0x2698000` | `0x2b2374b` | `0x2b2ef61` | `0x2b2f006` | `0x2b23661` |
| `0x2698f40` | `0x2b2c496` | `0x2b31e9e` | `0x2b31fcf` | `0x2b2c3f1` |
| `0x29c87b0` | `0x2b2a90e` | `0x2b31c7e` | `0x2b31dab` | `0x2b2a7dd` |
| `0x29c1ee0` | `0x2b21fb3` | `0x2b3250e` | `0x2b32645` | `0x2b21e6d` |
| `0x1535fd0` | `0x2b1d94e` | `0x2b32961` | `0x2b32a9f` | `0x2b1d89f` |

The last column is a different exception. While storing the result the
task may need to drop an old value. A failure there has its own protected
call and caught exception. The nullable destructor consumes that second
payload locally. In particular, the point task's `0x2b2c3f1` cannot be
used to infer the metadata reaching `0x29b08d7`.

Both wrappers have separate cleanup paths for formatting and payload
destruction. If formatting unwinds, their landing pads pass data and
metadata to `0x29e25b0` and `0x2c86ea0` respectively. The corresponding
conditional calls are `0x29e25cb` and `0x2c86ebb`. If the normal destructor
unwinds, the wrapper's landing pad tests size, conditionally releases the
box and resumes the unwind. It does not call the destructor twice.

## How the text witnesses were selected

The range worker branches to the unwrap panic at `0x26984e5` on a null
result. A shell helper reached from `0x1536292` has a guarded literal
panic at `0x5c85dd8`. These paths pass an odd encoded length through
`0x1680e60`. The two lock workers instead have a conditional call at
offset `0x60f` to `0x1680ba0`, which supplies an aligned formatting
argument pointer. The test at `0x5c812e0` chooses the descriptor using
the low bit. No particular point-worker payload is assumed.

Assuming the panic hook returns and unwinding is allowed, the panic
runtime forwards these descriptors to `0x5bb1950`. It invokes slot +32
to obtain the box and its new descriptor. The verifier follows both the
boxing function and the type probe in slot +24 of the returned descriptor.

| Input | Panic table | Boxing function | Box descriptor | Type probe | Compared at data VA |
| --- | --- | --- | --- | --- | --- |
| Encoded literal | `0x64c3188` | `0x5ca6200` | `0x64c3e20` | `0x5ca55f0` | `0x4503e0` |
| Format arguments | `0x64c31c0` | `0x5caa170` | `0x64c4120` | `0x5ca55e0` | `0x454c30` |

The two 16-byte identifiers agree with the
[independent Rust type probes](../RE-002-node115-dep-rust-std-panic-proof/README.md).
The formatter at `0x5ce1860` uses these identifiers to select message
formatting. Neither identifier is used as a destructor address.

## Scope, sources and checks

The evidence extends [the wrapper reconstruction](../RE-009-i3910-joins-reference/README.md),
[the task bindings](../RE-009-i3910-task-link/README.md),
[the two dynamic sites](../RE-009-i3910-indirect-fp/README.md) and
[the dependency transfer analysis](../RE-009-i3910-indirect-dep/README.md).
The [exception representation](../RE-012-panic-exception-payload-115/README.md)
and [join error test](../RE-009-node115-archive-join-error/README.md) provide
independent context. Tokio 1.52.3 and 1.53.1 have identical local source
digests for `src/runtime/task/error.rs` and `src/runtime/task/harness.rs`.
The latter's `cancel_task`, `panic_result_to_join_error` and `poll_future`
separate the two panic guards. The source comparison cannot select a
unique crate release.

Run from the repository root with the verified node artifact, Python 3.12
and Capstone 5.0.7.

```sh
p=research/work-items/RE-009-i3910-join-payload
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
nice -n 17 python3 -B "$p/verify.py"
```

[records.json](records.json) retains the instruction map and the selected
paths. The optional `--write` regenerates it. [local.log](local.log) records
generation and verification. [offline.log](offline.log) records the
single-CPU Linux replay. Both checks reject 12 in-memory changes to branch
conditions, metadata, result stores, split-pointer movement, slow-release
restoration, method selection, destructor and type probe.

This is a bounded static slice under normal ABI, ownership and allocation
rules. It assumes the observed task table survives until the reader takes
its output, that the read succeeds and that intermediate cleanup calls
return along the specified paths. The checker follows selected branch
and unwind edges, matches copy sites and tracks byte origins across the
identified moves. It does not solve all branch predicates, establish
runtime occurrence of the guarded panics, enumerate arbitrary indirect
callers or prove scheduler interleavings. No new byte windows or completion
gates are claimed.
