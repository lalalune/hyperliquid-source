# RE-010 #3924 · Create sub-account, arm 6

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source checkout `7f21f18d2f99514a8d8d5c84635931ecb883bada`. MIT.
The three entries remain separate router targets in the inventory at
`9a2a6afe921c4a56ff61f620fda1fd5f4cac156f`.

## Result

The independent Rust in `create.rs` reproduces all three complete parent
bodies. The ELF and compiler captures are parsed as data. No node,
network, account, signing operation or captured code ran.

| Copy | Wrapper / call | Handler FDE half-open range | Size | Raw equal | Fields | Equal outside fields | Placed equal |
|---|---|---|---:|---:|---:|---:|---:|
| Central | 0x2c182b0 / 0x2c185b7 | 0x285c7e0–0x285d19b | 2491 | 2389 | 27 | 2383 | 2491 |
| Timed | 0x5504260 / 0x5504877 | 0x5342e30–0x53436f6 | 2246 | 2159 | 23 | 2154 | 2246 |
| Recording | 0x551eda0 / 0x551f3b7 | 0x5343700–0x534413d | 2621 | 2525 | 25 | 2521 | 2621 |

In total, 7,073 raw bytes agree, including coincidentally equal bytes in
operand fields. All 7,058 non-relocation bytes agree. The 75 four-byte
fields are compiler-emitted PC32, PLT32 and GOTPCREL operands with
addend −4. The verifier checks the symbol role, kind, width, addend,
decoded field position, destination and dynamic binding. Applying those
relocations to the respective handler VAs gives **7,358 / 7,358 bytes**.
No internal branch, stack location, instruction or padding is masked.

The target extents come from actual FDEs. All instructions decode, each
local branch reaches an instruction boundary and the wrapper FDEs have
the recorded direct calls. The entry inventory cross-check is
[`entries.tsv`](../RE-010-node115-action-entry-inventory/entries.tsv).
The compiled extents come from complete `create` STT_FUNC symbols. The
verifier checks all direct local callee and internal GOT referent FDE
starts, the memcpy dynamic symbol and the _Unwind_Resume PLT jump. Its
`plan` maps both local and external symbols independently of displacement
bytes. `records.json` retains the target hex, frame records, actual object
relocations, raw and placed difference ranges, negative builds and test
statistics. `rebuilt.hex` holds the unplaced objects' function bytes in
table order. The dedicated registry shard is
[`action-dispatch-ad23-subaccount.json`](../../byte-windows/action-dispatch-ad23-subaccount.json).

## Established behavior

* The parent snapshots the 12-byte clock at +0x60, calls the key helper
  through 0x64e6a40 and propagates its error. A candidate already present
  in the user table produces error 231 with the full key before any
  volume or label work. Empty, single-entry and indexed cases differ.
  The single-entry path compares all 20 bytes at bucket offset +0x48.
* Central requests the owner's first volume word, then each existing
  child at +0x18 of a 64-byte row. On unsigned overflow it reports the
  overflow through 0x64e4ea8 and saturates. Timed and recording pass a
  chained iteration state, zero initial value and state pointer to
  0x5ab7f60 and 0x5ab80d0 respectively. These calls remain boundaries.
* The parent clones exactly the input UTF-8 byte length. An empty label
  uses the dangling address 1. The append helper through 0x64e6a48
  consumes this allocation. Its success discriminator is 418. Other
  tags follow the error path into the outer tag 15 result. The returned
  row supplies the child used for fees, default entries and success.
* The two calls through 0x64e6a50 read 120-byte settings. Comparison
  starts at +112, then compares five doubles beginning at +0. Two
  absent conditional groups ignore their payloads. When both counts
  at +104 are nonzero, the remaining checks compare seven doubles,
  the count and one last double at +96. Unordered comparisons differ.
  Only a difference writes presence 1 and the owner's settings to the
  child's fee entry. User and holding default entries follow.
* The 32-bit marker at +0 selects context generation when equal to 1,
  even for discarded events. The recording copy checks the signed
  minimum niche at +0xf58. When enabled it obtains a fresh timestamp,
  passes channel +0x1328 and descriptor +0x1310 and transfers the label
  in the 248-byte event. The event carries tag 2^63 + 7, owner, child,
  32-byte context and original clock. Without a sink the handler releases
  a nonempty returned label. Success carries tag 7 and the returned child.

For prior work on the helper behavior and aggregate state model, see
[the sub-account packet](../RE-010-node115-sub-account-handlers/README.md).
The layouts in this packet describe the touched fields and call ABI.
Opaque payloads and padding witness layout. Names for unobserved variants,
specific fee meanings and the original source-level types remain open.
The C ABI on the local hash adapter models a non-unwinding SysV call
with two seed words and a borrowed key. The code does not attribute the
original leaf to any source language.

## Offline checks and limitations

| Copy | Cases | Injected cleanups | Target instructions | Conditional edges | Calls | Landing offsets |
|---|---:|---:|---:|---:|---:|---|
| Central | 91 | 13 | 466/466 | 102/102 | 26 | 0x99d |
| Timed | 90 | 12 | 413/413 | 90/90 | 23 | 0x8a8 |
| Recording | 91 | 13 | 467/467 | 94/94 | 25 | 0xa1b, 0xa1d |

`cases.py` uses the repository's offline `x86_115` interpreter separately
on target bytes and placed compiler output. Fixtures validate call order
and arguments against a case model and compare result bytes, settings
writes, input preservation and ownership handoff. They cover every
single-key mismatch position, error transport, boundary lengths,
allocator failure, exact and overflowing totals, occupied and vacant
entries, absent optional groups, NaNs, signed zero, every policy double,
recording and discard. Values supplied by the fixture can deliberately
distinguish the preliminary key and the appended child. Some supplied
helper results isolate parent behavior even if a full helper would reject
that combination. This tests parent contracts, not helper implementations.

The verifier injects an exception pointer and selects the LSDA landing
pad at designated protected calls, including stress cases at leaf
calls. It checks the release and resume arguments. This models cleanup
control flow without claiming an actual unwinder ran or that every
callee can raise. The CIE, personality, LSDA, types, action-free sites
and extents agree. The central and timed ET_REL call-frame programs
have exactly four trailing DW_CFA_nop bytes beyond the target programs.
The recording program agrees byte for byte.

The central Location operand is bound to 0x6443cd8, whose relocated
string is `l1/src/qtys/impl_ntl.rs`, line 682, column 1. The independently
compiled Location names `create.rs` and its own call position. Both
records are preserved. This packet claims only handler text, excluding
the original linked diagnostic datum, adapters, helper bodies, broader
dispatch behavior, and whole-ELF equivalence.

Each build is repeated in a clean directory. The lib-mode, single-unit
control produces 2507, 2257 and 2524 bytes respectively. Additional
controls reject 58,864 individual target-bit flips, six malformed
relocation edits per copy, a plausible but wrong GOT slot which a masked
comparison alone accepts, and mutations to the duplicate code and
context predicate. The checker requires complete target instruction,
conditional-edge and landing-pad coverage. No shared progress gate changes.

## Replay

From the repository root with Linux x86-64 rustc 1.95.0, LLVM 22.1.2,
Python 3.12.3 and Capstone 5.0.7, the following reproduces the recorded run.

```sh
p=research/work-items/RE-010-i3924-ad23-subaccount
rustfmt +1.95.0 --edition 2021 --check "$p/create.rs"
python3 -B "$p/verify.py" --rebuild
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier pins rustc commit
`59807616e1fa2540724bfbac14d7976d7e4a3860`. For each of `central`,
`timed` and `recording`, the main compiler command is

```sh
rustc +1.95.0 --target x86_64-unknown-linux-gnu --edition=2021 -Dwarnings \
  --crate-name subaccount --emit=obj -Copt-level=3 -Coverflow-checks=yes \
  --cfg "$copy" --crate-type=bin -Ccodegen-units=16 -Clto=thin -Csave-temps \
  --out-dir "$scratch" "$p/create.rs"
```

The verifier selects the post-ThinLTO object by the `create` symbol.
Only Rust standard library code and declared call boundaries are needed.
The default check uses the saved compiler captures. `--write` rebuilds
and regenerates both captures and the dedicated shard. `offline.log`
records the clean rebuild and archive replay.

## Integrated registration

The first full catalogue run rejected the three per-record relocation
references because their owner records named the digest `source_sha256`.
The packet now uses `source_body_sha256`, the key that the registry checks
together with start, end and source offset. The original log predates this
metadata correction. Neither the compiled excerpts nor the references,
shard or comparison results changed.
