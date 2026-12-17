# RE-006 #3915 · Crossed-book diagnostic formatters

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference commit `59fce53986abe3c889f46f47910df70238def7ca`. Static only.
Two orderbook leads from the RE-001 residual ledger S3, both unregistered at
the reference commit. This packet compares the two Book formatters and their two SideMap callbacks
in lib.rs. It changes no acceptance gate.

## What connects the two leads to Book?

All addresses are ELF VAs. The following instructions occur in the two
12,076-byte caller FDEs previously identified by RE-006 orderbook closure.

| Caller | Top orders call | Formatter LEA | Formatter FDE (end exclusive) | Collector |
|---|---|---|---|---|
| 0x23d4790 | 0x23d7528 | 0x23d753d | 0x241e4b0..0x241e670 | 0x2cfd060 |
| 0x23d76c0 | 0x23da458 | 0x23da46d | 0x241f050..0x241f210 | 0x2cfb750 |

Each LEA supplies the first callback for the crossed-book panic template
at 0x43f060. The second and third fields are bbo and top_orders. Both sites
use Location 0x642f888, resolving to `l1/src/book/book/mod.rs:1153:17`.
This establishes a diagnostic path. The earlier RE-006 modify/cancel analysis
found that the observed callers disable this check. No runtime reachability
or execution of the panic is claimed.

The 132-byte formatting program at 0x44bac0 gives names to the reference
projections in the same order in both functions. The offsets are halfs +0xa8,
oid_to_key +0, cloid_tracker +0x38, then a temporary book_orders collection,
asset +0x110, user_states +0xe8, last_trade_px +0x108 and total_sz +0x118.
The space before last_trade_px has no preceding comma. The formatter builds
a scan from +0x88, +0x90 times 0x110, a zero index and +0x98. Both the
normal and unwind paths call 0x242f9d0 on the temporary.

The model interprets +0x98 as a live count. Both collectors call 0x235f180,
where 0x235f1c5 skips a low dword of 2 and the count decrements saturating
at zero. Both collectors compare against 64 at +0x145 and use separate
large-map builders at +0x16f. We model increasing slot indices with a vector
through 64 and a BTreeMap above it. This omits general sorting and duplicate
handling because this scan emits increasing unique keys. The collectors,
opaque field and slot Debug output, Rust library routines and drop glue
receive no byte credit. The field type tags distinguish callback families
and are not recovered source names or discriminants.

## Bid and Ask

The first callbacks at 0x22f4120..0x22f4164 and 0x22f4ee0..0x22f4f24 are
68-byte FDEs. At +0x13 each adds 32 to the base pointer for Ask. The LEA at
+0x17 supplies one formatting callback reused for both halves, respectively
0x2323ca0 and 0x2323be0. Both use the same 31-byte SideMap template at
0x44317d, Bid before Ask, then the fmt::write slot. These are first-party
formatting bodies attributed via the two Book references and the literal.
The two inner half renderers remain opaque.

The explicit sink adapters side_a and side_b use the same format_args!
expression as the Debug implementation. They model the observed first two
words of the formatter, just like book_a and book_b. The compiler-generated
Debug reference wrappers instead load those words later and are excluded.
The four sections are independent matches. A single linked Rust call graph
with identical lowering for every callback remains unproved.

## Reproduce from the repository root

Use Python 3.12.3, pyelftools 0.33, GNU c++filt 2.42 and Rust 1.95.0.
The verifier decodes .eh_frame and builds the locked crate twice in fresh
target directories with cargo rustc --release --offline --locked,
--emit=obj, relocation-model=pie and symbol-mangling-version=v0. The profile
uses overflow checks, one codegen unit and the release default opt-level 3.

```sh
p=research/work-items/RE-006-i3915-crossed-book-format
python3 "$p/verify.py"
CARGO_TARGET_DIR="$PWD/work/book-diag" cargo +1.95.0 test --offline --locked --manifest-path "$p/Cargo.toml"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

[records.json](records.json) preserves both source and target hashes, raw
difference offsets, the source template and every relocation with its target
destination. [bodies.bin](bodies.bin) concatenates the four unlinked object
sections unchanged. Each pair agrees in bytes and differs in symbols.
The comparison masks only the four bytes of each recorded PC32, PLT32 or
GOTPCREL field. No operand is placed. For each field the audit checks the
source symbol, offset, kind, addend and exact target instruction destination.
Six of the eight field callbacks differ between variants, as do the collectors.
The two shared callbacks are oid_to_key and cloid_tracker. Rust emits a
shared Orders<3> destructor for both. The audit checks exact helper FDE
starts, RELATIVE entries for fmt::write and panic_in_cleanup, the named
_Unwind_Resume PLT jump slot, and the complete equal .rodata template.

Raw equality is 397/448 and 398/448, with 388/388 equal outside relocations
in each Book. Each SideMap has 57/68 raw and 56/56 outside relocations.
The four sections total 909/1032 raw, 888/888 outside 36 RELAs. All qualify
only after normalization. [offline.log](offline.log)
records the two-build check, tests and rejection of a changed opcode, changed
literal, incorrect symbol, each altered displacement and a substituted
sibling callback per function (52 negative tests in total). Whole-component identity remains open.
The next question is whether the shared skip-and-enumerate helper can be
rebuilt independently, including its allocation failure paths.
