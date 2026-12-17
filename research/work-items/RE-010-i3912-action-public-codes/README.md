# RE-010 · #3912 · Public action error codes

Action wire and signing, Linux x86-64 node #115. ELF virtual addresses
refer to `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `9c7cc3f25b75738a051eadd2a28cba0814b28cc1`.

The [error-message comparison](../RE-015-node115-action-error-describe/README.md)
used synthetic codes. Can an exhaustive match on the 418 tags reproduce
both the function and its data? [check_codes.py](check_codes.py) retains
the prior Rust enum declaration and generates a match from the independently
authored [dispatch implementation](../../../src/action-dispatch/src/reply.rs).
Only the tag is modeled. The source values were recovered from the same
binary in the [original reply analysis](../RE-010-node115-action-error-replies/README.md).

## Observed code and callers

The FDE at `0x46f3210..0x46f321e` loads the first two bytes through RDI
(`0f b7 07`), addresses the table at `0x7de728` with a RIP-relative LEA
and returns its indexed u32 (`8b 04 81 c3`). There is no bounds check.
For example tag 2 selects 237 and tag 129 selects 356. Each of the
three callers at `0x25f77a0`, `0x46de430` and `0x4e4c690` selects its
masked arm at +0x120 for 67 tags. That arm passes the error pointer
through slot `0x64e5fa8` to this lookup and supplies the result, the
formatter at `0x1688a20` and template `0x449bd4` to `0x141e3a0`.

## Evidence

Change types: non-ui

Test results: Linux x86-64 on the base above plus this packet. Two
rustc 1.95.0 builds with the flags in the verifier produced identical
objects and outputs. All 418 Rust returns matched static lookup results.
The interpreter checked 1,254 caller branches, stopping at the entry
of each Display path or the formatting call for all 201 masked cases.

Proof of change: The complete 14-byte Rust symbol matches 10 bytes raw
and all 14 after placing the single R_X86_64_PC32 operand at +6 with
addend −4. All 1,672 table bytes match separately. Swapping the first
two Rust arms preserves all 14 placed bytes but changes outputs for tags
0 and 1. Ten individual instruction mutations and a four-byte shift of
the table reference fail comparison. Only the lookup enters the code
registry. No data or caller bytes are counted here.

Runtime logs: [Offline results](validation.txt), [unplaced Rust body](rebuilt.hex)
and [raw comparison, table and reference](record.json). Reproduce from
the root with Python 3.14.8 and the cached toolchain.

```sh
d=research/work-items/RE-010-i3912-action-public-codes
uv run --offline --with pyelftools==0.33 python -B "$d/check_codes.py" > work/action-codes.log
cmp work/action-codes.log "$d/validation.txt"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

The original source expression remains unknown. Only independently
compiled Rust ran. Invalid discriminants, actual formatting and the
static configuration path are outside this check. The remaining two
converter comparisons require their own writer and Debug vtable bindings.
