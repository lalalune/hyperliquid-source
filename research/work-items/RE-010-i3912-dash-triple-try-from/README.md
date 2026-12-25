# RE-010-i3912-dash-triple-try-from

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only;
the captured binary was never run. Issue #3912 (action-wire part list p03).

Status: **matches outside relocations** for 1 new window, 0x3b2c7e0..0x3b2ca8e (686 B, 655 B raw-equal, 8 relocation fields,
each checked by kind and destination). The extent was not registered on origin/main before this packet. No gate change.
Not compared here: CFI rows and the LSDA.

## Observations (offline.log, records.json)
- 0x3b2c7e0 is reached only through GOT slot 0x64e4cf0: one call each from 0x1fe9080, 0x1feaa10 and 0x5694860 (registered
  serde 1.0.229 ContentDeserializer::deserialize_seq instances) and from 0x3968880 and 0x396d0a0 (unregistered).
- It takes a String by value (freed with _rjem_sdallocx on every path), builds a split on the char 0x2d and collects it
  into a Vec of &str with 0x3d724e0 (Vec spec_from_iter_nested). Fewer or more than 3 parts give error tag 0x155. The first
  part is parsed as u64 (core from_str inlined: lone sign rejected, overflow-checked loop); any failure gives tag 0x154.
- Parts 2 and 3 go to 0x150d640 (through GOT slot 0x64e0b88), which returns a byte-tagged result with a 20-byte value at +1
  or an error pointer at +8. The error is released by calling the first word of the pointee as a function (the
  anyhow::Error drop shape) and replaced by tag 0xbb.
- Ok (tag 0x1a2) holds the u64 at +8 and the two 20-byte values at +0x10 and +0x24.

## Inferences (not proven by this packet)
- The by-value String and the serde callers fit a `TryFrom<String>` used through `#[serde(try_from = "String")]`. What the
  type is (for example an id written as number-address-address) is unknown; the error tags are those of the shared node
  error modelled in RE-010-node115-vote-global-check-number. The component is action-wire by the part allocation and the
  neighbour 0x3b2ca90 (Deserialize for Time, action-wire); no string in the body names the owner.

## Source and build
The workspace is RE-010-i3912-vote-global-parse-number (itself a copy of RE-010-node115-vote-global-check-number: rustc
1.95.0, opt-level 3, overflow checks, thin LTO, 16 codegen units) with three additions; only the try_from body is a claim
about node source:
- dec: error variants BadAddress = 0xbb and Parts = 0x155; `Addr([u8; 20])`; `parse_addr(&str) -> anyhow::Result<Addr>`
  (inline(never), anyhow 1.0.86 from src/node115-base/vendor) standing for 0x150d640.
- ext: the reconstructed body: collect `s.split(DASH)` into a Vec of &str; `let [n, a, b] = parts[..] else { return
  Err(Error::Parts) };`; then `n.parse()` mapped to tag 0x154 (stand-in name Negative) and `parse_addr(a)`, `parse_addr(b)`
  mapped to BadAddress, each with `?`; `Ok(Triple { n, a, b })` (see ext/src/lib.rs).
- app: one more call, so that the function is emitted.
Negative result from the probe: `if parts.len() != 3 { .. }` with `parts[0]`, `parts[1]`, `parts[2]` gives 638 B (the slice
pattern loads all six words right after the length test, as #115 does).

## Method
One compiled body; relocation fields are not linked against #115. verify.py requires every byte outside the 8 fields to be
equal and every field to lead to the #115 destination of its symbol (from_iter 0x3d724e0, parse_addr 0x150d640 through its
GOT slot, _rjem_sdallocx 0x635de30 through its GOT slot, _Unwind_Resume PLT 0x63f0a50).

## Reproduce
`python3 research/work-items/RE-010-i3912-dash-triple-try-from/verify.py` replays bodies.bin and records.json;
`--build DIR` (a new directory) recompiles with cargo +1.95.0 offline and requires the same bytes.
