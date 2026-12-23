# RE-010 · Outcome template keyword validation (0x44b8050)

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

- Question: which source produces the 358-byte function 0x44b8050..0x44b81b6?
- Claim: the complete .text FDE (358 bytes, 346 raw-equal) equals one compiled body outside its three relocation fields
  (two GOTPCREL calls of the sized free, one PC32 load of the message literal, whose 24 bytes are checked).
  Registry: shard research/byte-windows/fp-action-wire.json, id node115-template-keyword-44b8050. The extent was not registered
  on main before this packet; no copy entries were replaced. The rebuild searches every unregistered complete FDE of that length:
  this is the only match.
- Status: matched outside relocations. The error enum is a stand-in (see Source); the label describes the behaviour, not original names.

## What the body does (observed in #115)

rdi = 0x70-byte result, rsi = the 24-byte String (cap, ptr, len), read once at entry.

- len >= 31: free the buffer when cap != 0 (GOT slot 0x64df4a0, RELATIVE to 0x635de30, registered as tikv-jemalloc-sys
  _rjem_sdallocx), then store len at +0x18 and tag 0x158 (in that order).
- len == 0, or a character in { | } or : (UTF-8 decoded; '{'..'}' tested as c - 0x7b < 3, then c == 0x3a): store tag 0x191,
  the literal at 0x7d2bc0 (.rodata, "invalid template keyword") at +8 and its length 0x18 at +0x10, then tail-call the free.
- otherwise: move cap, ptr, len to +8, +0x10, +0x18 and store tag 0x1a2.

Callers (rel32 call scan): 0x44c12e3 in 0x44c0660..0x44c1cea and 0x44c294f in 0x44c2730..0x44c2deb, both unregistered. The second
loads "invalid template value" next to this call and walks a map with B-tree and VecDeque helpers. Inference, not checked: they
validate the keyword maps of outcome templates (UnvalidatedKeywordToHint / UnvalidatedKeywordToValue). Attributed to action-wire
with those template types.

## Source

harness/ is a Cargo workspace (rustc 1.95.0, opt-level 3, overflow-checks, lto = "thin", no external crates):

- action_error: Error stand-in with the layout of the action error of RE-010-i3919-exchange-template-guard (repr(u16), 0x158 =
  TooLong(Excess) with the length at +0x18, 0x191 = a static message, 0x1a1 makes the size 0x70 and the Ok niche 0x1a2) and the
  constructor Error::too_long(String), which frees the string and returns the length error.
- template_keyword: validate_keyword (never inlined) = bounded(s, 30), then the empty check and a char_indices loop.
  The global allocator is the MIT probe base of RE-010-i3919-exchange-l1map-try-collect-outlined (forwards like tikv-jemallocator).

Source details that decide the bytes. Each alternative was built during this work and differs; those scratch builds are not part
of this packet and no numbers are claimed for them:
- The constructor lives in the other crate and takes the String. It is not a leaf, so rustc does not inline it at the MIR level;
  the call writes straight into the result and ThinLTO inlines it later, which keeps the order length-then-tag. Constructing the
  error in the same crate stores the tag first.
- char_indices() instead of chars(): with chars() the four-byte path keeps a compare with 0x110000 that #115 does not have.
- bounded() returns a two-variant enum holding the String and tests len < limit + 1; the plain forms (len > 30, len < 31)
  place the too-long block differently.
- validate_keyword is not exported (called from main): an exported function returns the result pointer in rax, #115 does not.

These are forms that reproduce the bytes; the original source may differ in naming and structure.

## Reproduce

    python3 research/work-items/RE-010-node115-template-keyword/rebuild.py              (replay bodies.bin against the target)
    python3 research/work-items/RE-010-node115-template-keyword/rebuild.py --build DIR  (recompile into a new DIR; must reproduce)
    python3 -m unittest tests.test_template_keyword_115

The build goes through the fixed path /tmp/node115-template-keyword (a symlink to the checkout) as in the other RE-010 rebuilds,
and links with -Clinker=true (nothing is linked or executed). The replay checks the whole-FDE extent, equality outside relocation
fields and two negative controls (one flipped byte, a one-byte shift). offline.log holds the commands and outputs behind every
number here, including the target disassembly, the GOT relocation and the literal bytes.

## Unknowns

- Real names of the function, the error type and its variants.
- The two callers (5,770 and 1,723 bytes) are not matched.
