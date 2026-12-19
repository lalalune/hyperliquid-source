# RE-005 #3907: the #115 array and u32 encoder leaves on counting and byte-vector writers

- Component ID: `serialization` (issue #3907, audit #3929). No gate changes. No byte windows are registered;
  all 13 bodies already have compared identity windows in
  [RE-005-node115-serialization-codec-closure](../RE-005-node115-serialization-codec-closure/README.md)
  (12 owned by serialization, `0x29360e0` by `dependency:vendored-crates`). This packet adds behaviour vectors only.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual
  addresses with half-open ranges. The binary is read as data and never executed.
- Reference commit: origin/main `51ed33cba7`.
- Claim status: the rows are observations, produced by interpreting the target instructions. The type names
  (u32, [u64; 4], [u8; 20], [u8; 32]) are inferred from the operand widths and the offsets each body reads,
  not from symbols.
- Scope: 12 of the 13 encoder seeds of the codec closure (`ENC` in its `closure.py`) that no behaviour packet
  had interpreted, plus `0x29360e0`, the byte-order varint size writer one of them calls. The issue's
  behaviour gate asks for scalar boundaries, budget overflow and allocation failure with exact bytes and
  writer state; these are the fixed-array leaves every larger record encoder reaches.

| Body (FDE extent) | Role | Writer at encoder +0x10 | Overflow Location |
| --- | --- | --- | --- |
| `0x5822160..0x58221d7` | u32 size | pointer to counter | `0x64b0ef0` |
| `0x58222e0..0x582236c` | [u64; 4] size, 4 calls to `0x5822850` | pointer to counter | `0x64b0ef0` |
| `0x58223d0..0x582245f` | [u64; 4] size, 4 calls to `0x5822b90` | counter | `0x64b0ef0` |
| `0x2788050..0x27880e7` | [u64; 4] size, 4 calls to `0x29360e0` with `edx = 0` | counter | `0x6440bd8` |
| `0x29360e0..0x293617b` | u64 varint size; counter `[rsi]`, value `rcx`, byte order `dl` | (direct) | `0x6440bd8` |
| `0x58223a0..0x58223cb` | [u8; 20] size | counter | `0x64b0ef0` |
| `0x5822370..0x582239b` | [u8; 32] size | counter | `0x64b0ef0` |
| `0x27880f0..0x278811b` | [u8; 32] size | counter | `0x643b688` |
| `0x5822460..0x582248d` | [u8; 32] size | pointer to counter | `0x64b0ef0` |
| `0x58221e0..0x5822256` | [u8; 20] write, growth `0x5963a10` | `Vec<u8>` `{cap, ptr, len}` | - |
| `0x2787fd0..0x2788046` | [u8; 20] write, growth `0x231e050` | `Vec<u8>` | - |
| `0x5822260..0x58222d8` | [u8; 32] write, growth `0x5963a10` | `Vec<u8>` | - |
| `0x2788120..0x2788198` | [u8; 32] write, growth `0x231e050` | `Vec<u8>` | - |

The callees `0x5822850`, `0x5822b90`, `0x5963a10`/`0x5963650` and `0x231e050`/`0x231dc90` run as real target
code; earlier packets of this lane interpreted them
([scalar](../RE-005-i3907-scalar-encoder-emulation/README.md),
[ordered](../RE-005-i3907-ordered-varint-emulation/README.md)).

## Reproduce

```sh
python3 -B research/work-items/RE-005-i3907-array-encoder-emulation/verify.py          # rows, coverage and target mutants must match
python3 -B research/work-items/RE-005-i3907-array-encoder-emulation/rust_mutants.py    # four wrong Rust models must fail
(cd src/bincode-fork && cargo test --offline --test array_encoder_emulation_115)
```

Needs Python 3 with capstone (checked with 3.12.3 and capstone 5.0.7) and rustc 1.95.0. [offline.log](offline.log)
holds the output.

## Evidence

`verify.py` checks the digest and the FDE extent of all 19 bodies it runs. It checks that the GOT slots it
serves are the ones `.rela.dyn` binds: `0x64df480` malloc `0x6355830`, `0x64df588` realloc `0x635a7a0`,
`0x64df498` the allocation-error handler `0x141e264`, `0x64df520` the add-overflow panic `0x1681da0`, and
`0x64df508` memcpy (GLOB_DAT). It reads the three panic Locations: `0x64b0ef0`, `0x643b688` and `0x6440bd8`
each hold a relocated pointer to `0x439c31` (`z_forks/bincode-fork/src/enc/write.rs`, 37 bytes), line 78,
column 9. Every overflow row must name the Location its body passes in `rdi`; the script fails otherwise.

Inputs:

- u32 size: eight values (0, 1, 250, 251, 252, 0xFFFF, 0x10000, 0xFFFFFFFF) times nine counters (0, 1, 1000,
  u64::MAX - 5 .. u64::MAX). 72 rows.
- [u64; 4] size, three bodies: five arrays (all 0; 250, 251, 0xFFFF, 0x10000; 1, 0x10000, 251, u64::MAX;
  0xFFFFFFFF, 2^32, u64::MAX, 1; four u64::MAX, from 4 to 36 encoded bytes) times 39 counters (0, 1000 and
  u64::MAX - k for k = 0..36), so the overflow lands in every element and on both the marker and the payload
  add. 585 rows.
- `0x29360e0` directly: eight values crossing every width, byte order 0 and 1, nine counters. 144 rows.
- [u8; N] size, four bodies: counters 0, 1000, u64::MAX - N - 1, - N, - N + 1, u64::MAX - 1, u64::MAX. 28 rows.
- [u8; N] write, four bodies: operand bytes `10 11 12 ..`, a prefix of 0 or 5 bytes, free space 0..N+1; each
  row that allocates is repeated with its first, second, ... request refused. 224 complete and 208 refused
  rows.

1,261 rows in [vectors.tsv](vectors.tsv); counts, coverage and mutants in [verification.json](verification.json).

### Observed behaviour

1. The size bodies add a constant with one checked add: `cmpq $-N` then `jae` to the panic. On overflow the
   counter is unchanged (from u64::MAX - 31 the [u8; 32] size leaves u64::MAX - 31).
2. The u32 size `0x5822160` has arms for 1, 3 and 5 bytes only. Each multi-byte arm adds the marker byte first
   and stores it, then checks the payload; a payload overflow leaves the marker counted. The same holds for
   every element of the [u64; 4] bodies: an overflow in element k leaves elements 0..k-1 and, for a 2-, 4- or
   8-byte payload, the marker of element k in the counter.
3. `0x29360e0` ignores its byte-order argument for the count: `testb %dl, %dl` is followed by a `cmpq` that
   overwrites the flags. All 72 order-1 rows equal their order-0 rows.
4. The [u8; N] writers reserve the whole array once when `cap - len <= N - 1`, then copy N bytes with two
   (or one plus a dword) unaligned moves. Growth asks for `max(8, 2*cap, len + N)`. A refused request reaches
   `0x141e264(1, size)` and does not return; the vector is unchanged, as no byte is written before the reserve.
5. The two code units (`0x5822xxx` and `0x2787fd0..0x2788198`) give identical rows, and the three [u64; 4]
   bodies give identical rows; they differ in callee, writer indirection and Location only.

Instructions not reached: the error-forwarding arms of the three [u64; 4] bodies (`0x582234f..0x582235c`,
`0x5822442..0x582244f`, `0x27880ca..0x27880d7`, 4 instructions each). They copy a non-OK result of the element
encoder; the element encoders here return OK or panic, so the arms are dead for these callees. The other ten
bodies are covered instruction for instruction. Not reached in the callees: the capacity-overflow and
aligned-allocation arms of the two growth paths, as in the earlier packets.

### Target mutation controls

Fourteen one-byte edits each change rows:

| Edit | Rows changed |
| --- | ---: |
| `0x5822169` `fb->fc`: u32 one-byte threshold 252 | 8 |
| `0x58221b4` `fb->fc`: u32 5-byte overflow check at -4 | 2 |
| `0x582230a` `08->10`: second element read from +0x10 (`0x58222e0`) | 34 |
| `0x5822427` `18->10`: fourth element read from +0x10 (`0x58223d0`) | 71 |
| `0x27880ad` `18->10`: fourth element read from +0x10 (`0x2788050`) | 71 |
| `0x293615c` `f7->f8`: 9-byte overflow check at -8 (`0x29360e0`) | 11 |
| `0x5822377`, `0x27880f7`, `0x582246a` `e0->e1`; `0x58223a7` `ec->ed`: size overflow check one short | 1 each |
| `0x58221f6` `13->14`, `0x5822279` `1f->20`: grow one byte later | 4 each |
| `0x2787fe6` `13->12`, `0x2788139` `1f->1e`: grow one byte earlier | 2 each |

## Implementation and comparison

[`src/bincode-fork/tests/array_encoder_emulation_115.rs`](../../../src/bincode-fork/tests/array_encoder_emulation_115.rs)
replays every row through `EncoderImpl` with `standard()` (order-1 rows of `0x29360e0` with
`standard().with_big_endian()`):

- counting rows on `EncoderImpl<SizeWriter>` for the inline bodies and `EncoderImpl<&mut SizeWriter>` for the
  pointer bodies, with `u32::encode`, `[u64; 4]::encode`, `[u8; N]::encode` or `write_u64`;
- byte-vector rows on `VecWriter::with_capacity(prefill + free)` holding the same prefix, with
  `[u8; N]::encode`. A global allocator in that test binary records every request and returns null for the
  refused one.

All 1,261 rows agree on the final counter, or on bytes, length, capacity and the full sequence of allocation
sizes, including the 208 refused rows. No crate source changed.

Termination differs and is asserted as such. Where #115 panics with Location `enc/write.rs:78:9`, bincode-fork
returns `EncodeError::Other("size overflow")`; where #115 calls `0x141e264`, it returns
`EncodeError::Other("allocation failed")`. The writer state left behind is the target's in both cases.

`rust_mutants.py` applies four wrong models to `src/bincode-fork/src/enc.rs` and restores the file afterwards:

| Wrong model | Result |
| --- | --- |
| byte array written one element at a time | fails |
| size writer saturates instead of refusing the add | fails |
| fixed array prefixed with its length | fails |
| `try_reserve_exact` instead of amortized growth | fails |

## Results and limitations

- 1,261 rows; Rust agrees with all 1,261. Target mutants: 14 of 14 detected. Rust mutants: 4 of 4 detected.
  Ten of the 13 bodies are covered instruction for instruction; the other three miss only the dead
  error-forwarding arm.
- malloc, realloc and memcpy are test doubles. The growth policy comes from the interpreted growth bodies.
- The panic versus error difference is a modelling choice of the crate, not a match.
- With this packet all 13 encoder seeds of the codec closure have behaviour rows (`0x58220e0` in the scalar
  packet). Not covered: fixed-int configuration (no seed uses one), i128/u128 and signed encoders, and the
  container encoders above the leaves.
- Next question: which of the 148 closure encoders are containers over these leaves whose element order and
  error precedence still lack vectors?
