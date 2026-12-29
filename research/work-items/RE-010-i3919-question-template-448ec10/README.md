# RE-010 #3919 — Question and outcome template registration at `0x448ec10`

The Rust function [`register`](src/main.rs) matches **875/875 bytes** of
Linux x86-64 node #115 after 17 ELF RELA placements. The FDE at
`.eh_frame+0x5fea0c` covers virtual addresses `[0x448ec10, 0x448ef7b)`
(decimal `[71887888, 71888763)`). The comparison includes the cleanup
blocks and ends before five `cc` alignment bytes.

## Evidence and scope

At base `bdf0209e0c6575b86b7744231799e5ca62c6ec45`, the
[exchange inventory](../RE-010-node115-exchange-binary-inventory/open.tsv)
lists this entry as open. This packet adapts the adjacent `0x448e890`
work item's allocator declarations, registry model and ELF checks from
reference patch `081140750c3988f99957fb514ecdcf5e6433496d`.
All symbol, variant, type and field names here are inferred.

Three indirect calls at `0x2c5a3e8`, `0x55d0918` and `0x55d2a78` use
GOT slot `0x64e7da8`. Each finds the registry at offset `0x1f8`, passes
stack addresses for the ID and template, and compares the returned
16-bit tag with `0x1a2`. The function consumes the ID and template.

1. Check a one-element slice of ID references at `0x448ec45`. An error
   returns the 112-byte result before any kind-specific checks.
2. Dispatch on template +80. A question goes straight to validation.
   A standalone pair needs two nonempty side names. The checks at
   `0x448edf3` and `0x448ee1a` use byte lengths at +96 and +120. Adding
   nine bytes must give at most 100, so 91 passes and 92 fails.
   The nine-byte allowance is consistent with `template:` in the adjacent
   helper. Borrowing `str` and retaining the overflow fallback in
   `prefixed_len` reproduce both arithmetic branches.
3. For a named outcome, use the parent ID at +88. The deque path checks
   the returned index, wraps at capacity and uses a 152-byte stride with
   value offset 24. The tree path uses a 128-byte stride. A hit drops
   the eager `ok_or` error and requires the parent word at +80 to be
   `0x8000000000000000`. Each local rejection returns message tag `0x191`.
4. Validate the template at `0x448ec8c`. On success move the 24-byte ID
   and 128-byte template to insertion at `0x448ed19`. Drop any replaced
   value and return `0x1a2`. On rejection drop the input template and
   free the ID if its capacity is nonzero.

| Role | Node VA or slot → destination |
| --- | --- |
| ID check, keyword validation, insertion | `0x448e3b0`, `0x4492f10`, `0x3ce1b50` |
| Tree and deque searches | `0x35bee20`, `0x455c510` |
| Template and error drops | `0x44e3b70`, `0x44e0810` |
| Sized deallocation | `0x64df4a0 → 0x635de30` |
| Panic during cleanup | `0x64df4c0 → 0x1680cab` |
| `_Unwind_Resume` PLT and jump slot | `0x63f0a50`, `0x64ee178` |
| Invalid side, ID and parent kind messages | `0x7d266f` (26), `0x7d06af` (19), `0x7d2689` (42 bytes) |

The 48-byte LSDA at `0x33b404` matches rustc. Exceptions from either
validator, lookup or eager error drop reach `0x448ef4e`, which drops the
template before ID cleanup. If the normal error-path template drop
unwinds, `0x448ef49` skips the second template drop. Both paths resume
unwinding. A second panic during cleanup reaches `0x448ef75`.

Only the registration body is claimed. The helper models use a single
tree leaf, sorted insertion, single-ID duplicate and limit checks, and
simple keyword matching. The verifier checks the callee references to
the three validation messages, the 10,000 limit and the placeholder
format. Full container transitions, validators and destructors remain
separate work. The error drop uses `black_box` to keep the call observable.
Object emission uses the jemalloc ABI declarations in [allocator.rs](src/allocator.rs).
Tests use the system allocator and inject faults, including a second
panic in an isolated test child with core dumps disabled. The node is
read only as data. No component gate or catalogue record changes.

## Offline reproduction

Use Linux x86-64, plain rustc 1.95.0 (`59807616e`, LLVM 22.1.2), a system
linker for the tests, Bash, Python 3.10+ and GNU utilities. Run here with
the compiler on PATH or set `RUSTC` to its absolute path. The default
node path is the one below.

```sh
export RUSTC=/tmp/neon_762b/rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/rustc
./check.sh /tmp/neon_758_hl/hl-node
./check.sh /tmp/neon_758_hl/hl-node | cmp - offline.log
sha256sum -c MANIFEST.sha256
```

The focused disassembly used GNU objdump 2.42 with
`-d -Mintel --start-address=0x448ec10 --stop-address=0x448ef7b`.
[check.sh](check.sh) emits objects and a separate test executable directly
with rustc. [compare.py](compare.py) checks the node digest, symbol extent,
FDEs, frame instructions, LSDA, callers, GOT and PLT. For each of ten
PLT32, four PC32 and three GOTPCREL fields it verifies the opcode, offset,
symbol or literal, zero placeholder and addend of −4. It writes the
destination plus addend minus field VA in memory and compares every
byte without masking. The destination table is fixed independently of
the bytes read for comparison.

| SHA-256 | Input or result |
| --- | --- |
| `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` | hl-node #115 |
| `6e36bc9871fec835ae14abf7e2b1b27fad7d0a4a133450abc8be7eadadc5b55b` | raw rustc body, 60 differences |
| `bcc69386e39e7b4a6ee5be4c717c9b923830f4c3b02154329ce9c360464c4166` | placed body and target, zero differences |

[offline.log](offline.log) records the comparison, rejection of separate
one-byte changes at +0x35 (call opcode) and +0x181 (GOT displacement),
and 12 [behavior tests](src/tests.rs). Test timing is omitted for repeatability.
