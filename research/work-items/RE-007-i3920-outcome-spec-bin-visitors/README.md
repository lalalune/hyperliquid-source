# RE-007 #3920 · OutcomeSpec MessagePack reader over bin bytes

Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis
and own Rust builds only; no captured program ran. New MIT code.

## Question

What is 0x1864ff0 (220 B, complete FDE), on the dex-registry p01 list?

## Observations (from #115)

- It reads a byte cursor {ptr, end, count}. When the cursor is empty or absent it calls a shared error helper with
  the text struct OutcomeSpec with 5 elements and a &str Expected vtable.
- Otherwise it takes the first byte, checks count for overflow and builds invalid type: ..., expected ... with
  Unexpected::Unsigned(byte) and a visitor vtable whose expecting text is tuple struct SideMap.
- Result tag 0x8000000000000000 (Err niche) is written in both paths. offline.log lists the decoded operands.

## Inference

This is the derived OutcomeSpec visit_seq monomorphised for serde_core::de::value::SeqDeserializer over
Copied<slice::Iter<u8>> with rmp_serde::decode::Error. rmp_serde 1.3.0 builds that deserializer when a bin value
arrives where a struct is expected (decode.rs, Bin8/16/32 arm). The first field is a SideMap tuple struct, which
cannot be read from a u8, so the rest of the body is dead and folds away.

## Result

The harness (harness/l/src/lib.rs, Rust 1.95.0, opt-level 3, overflow checks, thin LTO, 16 codegen units, vendored
serde 1.0.229 and rmp-serde 1.3.0 through repo-relative patch paths) compiles a body that equals 0x1864ff0 outside its
relocation fields.

| Window | Bytes | Raw-equal | Component |
| --- | ---: | ---: | --- |
| 0x1864ff0 OutcomeSpec visit_seq over bin bytes | 220 | 181 | dex-registry |

The 39 remaining bytes are relocation fields. They are not linked from the probe: census.json records each field, and
visit.py checks that the #115 fields name the same kinds of objects (function starts, GOT slots, relocated data) and
that the #115 operands carry the texts struct OutcomeSpec with 5 elements and tuple struct SideMap. A one-bit change
outside the fields is rejected (census.verify of RE-008-alt-state-decoders).

## Codegen notes

- The derived reader passes the &str and its vtable to rmp_serde invalid_length. With the struct reader as the only
  caller, LLVM specialises invalid_length on that vtable and the compiled body loses the vtable argument and does not
  match. The harness therefore also decodes (String, u64) and [u64; 3], whose readers pass other Expected vtables.
- The other fields of OutcomeSpec do not reach the body; their types come from earlier harnesses
  (RE-005-i3912-l1map-rmp-visitors) and are not fixed by this window.

## Not registered

0x1827e00 and 0x1827ee0 have the same bytes outside relocations, but their operands carry struct Book with 8 elements
(offline.log) and other SideMap visitor vtables. visit.py rejects them (not_selected.text = 2). Reproducing them with a
Book type in this harness changed inlining: a generic Book<T> and two separate Book types both compiled to longer
bodies that do not match, and the second also broke the OutcomeSpec match. They stay open.

## Reproduce

    p=research/work-items/RE-007-i3920-outcome-spec-bin-visitors
    python3 $p/visit.py --verify                    # stored bodies against #115, no compiler
    cd $p/harness && CARGO_TARGET_DIR=/some/tmp RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" \
        cargo +1.95.0 build --release --offline --locked
    python3 $p/visit.py --verify --rebuild /some/tmp/release/deps

Test: tests/test_dex_registry_outcome_spec_bin_visitor_115.py.
