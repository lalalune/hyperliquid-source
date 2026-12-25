# RE-010-i3912-vote-global-parse-number

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only;
the captured binary was never run. Issue #3912 (action-wire part list p03).

Status: **matches outside relocations** for 1 new window, 0x421e630..0x421e8b1 (641 B, 615 B raw-equal, 7 relocation fields,
each checked by kind and destination). The extent was not registered on origin/main before this packet. No gate change.
Not compared here: CFI rows and the LSDA (verify.py of the source packet does not compare them either).

## Observations (offline.log, records.json)
- 0x421e630 is reached only through GOT slot 0x64e6ae8: 28 indirect calls from 0x28cd7a0, 0x28d8ad0, 0x28d8c30,
  0x538cd30, 0x5397b50, 0x53a2970 and 0x53a2ad0 (verify.py checks that there are no other uses). 0x28d8ad0, 0x28d8c30,
  0x53a2970 and 0x53a2ad0 are the registered vote_global number readers of RE-010-node115-vote-global-check-number.
- The body takes a String by value, parses it with 0x43099f0 (Result of Decimal and the shared error, Ok tag 0x1a2),
  converts with rust_decimal ToPrimitive::to_f64 (0x5c44b40), builds error 0xaf before the test and releases it through
  0x42320d0 when a value exists, then builds error 0x154, tests the float class (zero, positive subnormal or positive normal)
  and returns Ok(value) or the 0x154 error. The String is freed with _rjem_sdallocx on every path; the landing pad frees it
  and resumes.

## Source and build
The workspace is a copy of RE-010-node115-vote-global-check-number (rustc 1.95.0, opt-level 3, overflow checks, thin LTO,
16 codegen units, same Cargo.lock and patches) with one change: its stand-in parse_number in ext/src/lib.rs is replaced by

    pub fn parse_number(text: String) -> Result<f64, Error> {
        let value = number(&text)?;
        (value.is_finite() && value >= 0.0).then_some(value).ok_or(Error::Negative)
    }

where number() is that packet's existing helper, parse_decimal(text)?.to_f64().ok_or(Error::NotANumber). The Error,
Decimal, parse_decimal and to_f64 stand-ins of that packet are used unchanged (they are not claims about node source; the
error tags 0xaf and 0x154 are the target's).

Negative results from a scratch probe (not committed): with the two steps written inline
(`let d = parse_decimal(&s)?; let f = d.to_f64().ok_or(..)?;`) the two error paths do not merge (567 B); the condition
`value >= 0.0 && value.is_finite()` gives the complementary class test (588 B); a 4-variant error stand-in and a separate
dec crate gave `test al,1` instead of the target's `cmp rax,1` after to_f64 (648 B). The source packet's crate layout and
error type give the target's 641 B.

## Method
One compiled body; relocation fields are not linked against #115. verify.py requires every byte outside the 7 fields to be
equal and every field to lead to its symbol's #115 destination (parse_decimal 0x43099f0, to_f64 0x5c44b40, drop_in_place of the
error 0x42320d0, _rjem_sdallocx 0x635de30 through its GOT slot, _Unwind_Resume PLT 0x63f0a50).

## Reproduce
`python3 research/work-items/RE-010-i3912-vote-global-parse-number/verify.py` replays bodies.bin and records.json;
`--build DIR` (a new directory) recompiles with cargo +1.95.0 offline and requires the same bytes.
