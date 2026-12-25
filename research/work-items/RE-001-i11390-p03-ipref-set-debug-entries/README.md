# RE-001-i11390-p03-ipref-set-debug-entries: DebugSet::entries over a BTreeSet<&Ipv4Addr>, 1 window matches outside relocations

Issue #11390 (rust-core lane p03). Target node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result (from `offline.log`)

One window, 587 bytes, 526 raw-equal, newly registered in `dep-rust-core-p03.json` (shape f7223296f6):

| Window | Bytes | Raw-equal | Component / dependency | Only caller |
|---|---:|---:|---|---|
| `0x50edbc0..0x50ede0b` | 587 | 526 | transport / rust-core | `0x53d56f0` `<&BTreeSet<_> as Debug>::fmt` (sysroot) |

The window is a complete #115 `.eh_frame` FDE equal to the rebuilt body of
`<core::fmt::builders::DebugSet>::entries::<&&Ipv4Addr, btree::set::Iter<&Ipv4Addr>>` outside the 4-byte relocation
fields. `packet.py --verify` decodes every field from #115 and checks its destination, and rejects 523 one-bit changes
outside the fields; a clean rebuild gives the same body. References: 3 calls to
`<btree::map::Iter<&Ipv4Addr, SetValZST> as Iterator>::next` whose rebuilt body equals the #115 callee `0x51343f0`
(already registered), 6 GOT calls whose slots hold `<Ipv4Addr as Display>::fmt` (`0x16885f0`) and
`PadAdapter::write_str` (`0x1686bd0`), and 7 constants (separator strings, PadAdapter vtable) equal to the rebuilt data.

## Observed, inferred, open

Observed: the body has the same instructions as the Ipv4Addr instance `0x50ee2b0`
(RE-001-i11390-p03-ipv4-set-debug-entries) except that the element is loaded once more (`mov rdi,[item]`) before the
Ipv4Addr Display call; the `next` callee `0x51343f0` keeps len at leaf +0x62 and edges at +0x68, i.e. 8-byte keys with
zero-sized values. Its only caller `0x53d56f0` (`<&T as Debug>::fmt` with the BTreeSet Debug inlined: open brace,
entries, close brace) has its address taken once, in `0x582a2a0`, a transport `LimitedDebug` 10,000-byte diagnostic
formatter (RE-012-node115-transport-encode-and-diag-twins). That is the basis for the transport component; the code
itself is rust-core generic code.

Inferred: the key is a thin pointer to an Ipv4Addr. The harness builds it as `&'static Ipv4Addr`. A scratch control
with `Box<Ipv4Addr>` (same harness otherwise, logged) gives 585 bytes and does not match, so the reference form is the
one that reproduces the body in this build context; that does not prove the node source uses a reference.

Open: the transport type and field that hold this set are not named here.

## Build

Rust 1.95.0, `opt-level = 3`, `lto = "thin"`, `overflow-checks = true`, `-Csave-temps`, `codegen-units = 4`, no
dependencies (std only). The harness is the ipv4 packet harness (same codegen-unit sizing modules `sm`, `fd`, `IpFill`)
with the set element changed. Controls in `offline.log`: 752 bytes at 16 and 5 units, 815 at 3 units, and at 2 and 1
units `entries` is inlined (no symbol). The harness is compiled, never run.

```
sh research/work-items/RE-001-i11390-p03-ipref-set-debug-entries/rebuild.sh NEW_TARGET_DIR
python3 tools/run_tests.py --only tests/test_i11390_p03_ipref_set_debug_entries_115.py
```
