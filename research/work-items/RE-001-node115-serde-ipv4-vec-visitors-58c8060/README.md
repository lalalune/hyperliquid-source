# RE-001 #3915 · serde VecVisitor<Ipv4Addr> and VecVisitor<Key> visit_seq over serde_json (0x58c8060, 0x58cb880)

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

owners.tsv gives both FDEs to `crate:serde_json` (lead, by callers). They are serde's
`<Vec<T> as Deserialize>::deserialize::VecVisitor<T>::visit_seq` over serde_json's `SeqAccess<StrRead>`,
so the windows carry `dependency: vendored-crates` under component `foundation`, like the other serde
VecVisitor windows. No window covered either extent.

## Evidence

Change types: non-ui

[probe/](probe) is a cargo workspace (serde 1.0.229, serde_json 1.0.154, pinned in Cargo.lock): crate
`l` deserializes `Vec<Ipv4Addr>`, `Vec<Key>` and `BTreeMap<Key, usize>` from JSON, with
`enum Key { Ip(Ipv4Addr) }` derived as in RE-012-node115-priority-json-5260b00; crate `m` is the
binary with the jemalloc allocator. Release profile: opt-level 3, overflow checks, `lto = "thin"`,
crate `l` at 4 codegen units. [record.py](record.py) builds it with `cargo rustc -p m -- -Csave-temps`
and compares the post-ThinLTO `visit_seq` functions with the native FDEs.

| Native | T | Bytes | Non-relocation equal | Relocations bound |
| --- | --- | ---: | ---: | ---: |
| 0x58c8060 | `Ipv4Addr` | 309 | 281 / 281 | 7 |
| 0x58cb880 | `Key` | 297 | 273 / 273 | 6 |

Both relocation-qualified (not raw-equal), newly registered as `node115-dep-serde-ipv4-vec-visitor-58c8060`
and `node115-dep-serde-key-vec-visitor-58cb880`. Every field is bound to its expected destination:
`SeqAccess::has_next_element` 0x525ca70, `deserialize_str` 0x525f3f0 with the 12-byte string
`IPv4 address` at 0x91b2f0 (bytes checked), the `Key` reader `deserialize_enum` 0x5ab1510 (registered
as `node115-fp-i3927-priority-json-5ab1510`), `RawVec::grow_one` through GOT 0x64e6130 to 0x5962cb0,
`_rjem_sdallocx` through GOT 0x64df4a0 and `_Unwind_Resume`. An opcode mutation is rejected and a
destination mutation is detected for each. Both body hashes are unique shapes in the part lists. All
numbers are in [offline.log](offline.log).

Build findings (from the controls, both rejected, see compiled.json):

- With crate `l` at 2 units the visitors are inlined into their callers (no symbol); at 5 units they are
  310 B / 299 B. At 4 (and 3) units the vector pointer and length stay in registers across
  `has_next_element` and the element read and only `grow_one` reloads them, as in #115.
- Run 4 notes (orderbook-p03): a harness with only `Vec<Ipv4Addr>` matched only at 2 units; adding the
  `Key` users moved the match to 3 and 4 units. The match depends on the codegen-unit partition, which
  the probe imitates but does not claim to be the real crate's.

Unknowns: which first-party crate owns these instances (the callers are serde_json's `deserialize_seq`
instances), and its real partition.

Reproduce: `python3 record.py --out <scratch dir>` (add `--write` to rewrite bodies.bin and
compiled.json). Test: `tests/test_serde_ipv4_vec_visitors_58c8060_115.py`.
