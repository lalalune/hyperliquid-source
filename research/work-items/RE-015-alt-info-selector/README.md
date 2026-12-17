# RE-015-alt-info-selector • #3921 Info API selector and asset responses

Linux x86-64 hl-node #115 at artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline 20af3c520. Addresses are unrebased ELF VAs. The question is
whether the remaining 60 references in three registered FDEs can be
predicted without reading the operands under test.

## Evidence

* 0x2744200, 2,554 bytes. Recompile src/node115-first-party-byte-census
  and select info_request::visit_str_json. The 55-variant slice and
  unknown-variant call remain bound by RE-012-i3921-info-api-reference-placements.
  Applying just those two relocations reproduces that packet's partially
  linked hash. The object supplies the complete **24** offsets for the
  switch at +20. Only the table at 0x5f4ee8 satisfies all base-relative
  arm equations. The remaining 40 PC32 references use the first aligned
  occurrence of each compiler cst16 vector, including repeated chunks.
  The previous replay had no object table and described a 20-arm lead.
* 0x2ed7ce0, 592 bytes and 0x2ed7f30, 496 bytes. Use the existing
  PerpAssetCtxApi and SpotAssetCtxApi compiler bodies from the Wave 4
  serialize census after the earlier reference placements. The Rust
  harness's 16-byte field strides identify the candidate optional values
  (perp premium, markPx and midPx, spot midPx). The scalar fields
  have 8-byte strides. These are placement hypotheses. In particular
  markPx uses different helpers in the two methods.
* Two separate serializers corroborate each helper. TwapState sz and
  ApiPosition positionValue call 0x2ebfd30. TwapState stopPx and
  ApiPosition entryPx call 0x2ec4170. TwapState and UserFeesApi share
  the closing brace at 0x641ae0 and the same close call. The replay
  checks RIP loads, keys, lengths, E8 operands and FDEs at the peer
  sites. oraclePx uses the first 8-byte aligned literal at 0x459be8.

## Comparison

linked-comparison.json retains field destinations, switch arms, vectors, peers,
previous difference offsets and linked hashes. linked.bin contains
compiler code after PC-relative placement. The three windows go from
3,402 to 3,642 equal bytes. All masks are removed. A mutation in each
of 60 fields, three opcode corruptions and a wrong peer key are rejected.
No extent or gate change. The serializer harnesses use archived objects.
Only the selector was rebuilt twice here. Its cold error helper is an
ABI model. Neither the helper internals nor complete request handling
are established by this match.

Registration exposed a replay blocker. With a second placement layer,
the #3921 rebuild.py --verify pass counted only 165 upgrades and failed
with “linked-code.bin differs from fresh derivation”. Its one-level
lookup took the three final bodies as compiler inputs. Walking back to
the packet's own evidence restores the original inputs. Only the reader
and its manifest pin changed there. The original 168 results, linked
blob and negative controls replay unchanged. Next identify independent
argument-layout witnesses for the async lock-scope calls.

## Offline replay

From the repository root with Python 3.12.3, Linux x86-64 and rustc
1.95.0 (59807616e), edition 2021 rlib, opt-level 3, overflow checks
enabled, --emit=obj. The write pass refreshes registration and compares
two fresh compiler objects. Omit it for read-only checks. See offline.log.
No captured binary was executed.

```sh
export PYTHONDONTWRITEBYTECODE=1 CARGO_TARGET_DIR=$PWD/work/target-consensus-evm-alt
p=research/work-items/RE-015-alt-info-selector
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --offline --locked --manifest-path src/node115-first-party-byte-census/Cargo.toml
python3 research/work-items/RE-012-i3921-info-api-reference-placements/rebuild.py --verify
python3 -m unittest -v tests/test_alt_info_selector_115.py tests/test_info_api_i3921_reference_placements_115.py
python3 "$p/replay.py" --write
```

## Independent cross-check

The concurrent RE-012-i3921-info-api-enum-and-ctx-raw-equal packet
on fbba4e4cf independently obtains the same 3,642 linked bytes.
Its --check replay indexed an empty PC32 list after our registry
placement. Its input lookup now follows prior_candidate while the
selected row has no relocations, checking identity at each step.
The existing previous.json and all comparison outputs remain unchanged.
The two implementations count once. See offline.log for the joint test.

```sh
python3 -B -m unittest -v tests/test_info_api_i3921_enum_and_ctx_raw_equal_115.py tests/test_alt_info_selector_115.py tests/test_alt_info_future_cleanup_115.py
```
