# RE-008 node-runtime. drop_in_place of Option<BTreeMap-or-VecDeque enum>, twin FDEs 0x51b5450 and 0x51b5fd0 (2x301 B)

Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison only: the captured binary is never run, and the probe is compiled but never run. No gate change.
Slot consensus-evm-alt (node-runtime, `>= 0x4000000`).

## Result

`verify.py` builds `source/main.rs` with rustc 1.95.0 (opt-level 3, overflow checks, ThinLTO, 3 codegen units,
saved objects) twice. The compiled `drop_51b5450` and `drop_51b5fd0` are each 301 bytes, the length of the complete
#115 .eh_frame FDEs at 0x51b5450 and 0x51b5fd0. Each equals #115 outside its 10 relocation fields: 268 bytes raw-equal,
261/261 non-relocation bytes equal, 0 non-relocation differences (offline.log, records.json). Filling the fields with the
#115 destinations gives the #115 bytes exactly. A single flipped byte is rejected at every position outside the fields
(602 controls). A source control (deque row value 0x260 -> 0x258 bytes) gives different bytes. Both windows are newly
registered in research/byte-windows/consensus-evm-alt-w1.json, component node-runtime with dependency `rust-core`
(drop glue).

## Observations (#115)

- The qword at +0 is read once into r14. 0x8000000000000001 returns at once (None).
- 0x8000000000000000 selects a BTreeMap at +8 (root +8, height +0x10, length +0x18). The std `BTreeMap::drop`
  / `IntoIter::drop` loop is inlined: an IntoIter is built at rsp+0x18, `dying_next` is called out of line
  (0x51dc0c0 / 0x51e5ef0, registered alloc instances), each value at `node + idx*0x260` is dropped by 0x51c4410
  (registered drop_in_place), and the unwind edge calls the registered DropGuard drop (0x51bdc50 / 0x51be520).
- Any other value is a VecDeque capacity: `<VecDeque as Drop>::drop` is called out of line (0x585d9b0 / 0x585bfc0,
  registered; their element loops call 0x57e28b0 at row+8 with a 0x268-byte stride), then `_rjem_sdallocx(ptr, cap*0x268, 0)`
  is tail-called through GOT 0x64df4a0 (RELATIVE 0x635de30). The capacity is kept in r14 across the call, not reloaded.
- Cleanup pads: deque buffer free then `_Unwind_Resume` (PLT 0x63f0a50); `panic_in_cleanup` through GOT 0x64df4c0
  (RELATIVE 0x1680cab).
- The two FDEs differ only in call destinations. Both are called back to back from the cleanup path of 0x51cf360
  (owner row: node-runtime, node/src/aux.rs:262): 0x51d0cf2 -> 0x51b5fd0 on rsp+0x250, 0x51d0cff -> 0x51b5450 on rsp+0x218.

## Inference (layout model, not recovered source)

- `Option<Tail<K>>` with `Tail<K> = { Map(BTreeMap<K, V>), List(VecDeque<(K, T)>) }`, K 8 bytes, V and T 0x260 bytes.
  The deque row stride 0x268 with T at +8 and the map value stride 0x260 support the same 8-byte key in both arms.
  The two out-of-line drop copies (0x51c4410, 0x57e28b0, both 188 B) suggest V and T are the same type in different CGUs;
  the probe uses two stand-ins (`Item`, `Entry`) that call inline(never) functions.
- The twin needs distinct BTreeMap/VecDeque monomorphizations; the probe uses `u64` and a `Key(u64)` newtype. The real
  key types are not established.
- Keeping the capacity in r14 across the VecDeque::drop call needs a by-value (noalias) drop: the probe drops
  `Option<Tail<K>>` by value. `ptr::drop_in_place(*mut _)` reloads the capacity (+8 bytes of stack, different registers).
- Inlining of BTreeMap::drop into the function depends on CGU partitioning: 3 codegen units reproduce both #115
  inlining decisions in this probe (1, 2, 4+ do not). This is a probe build setting, not a claim about the node's CGU layout.

## Not established

- The real Rust types (key, value, the enum and the owning struct in node/src/aux.rs) and field names.
- Why the node keeps two drop_in_place copies of the 0x260-byte value type.

## Reproduce

    python3 research/work-items/RE-008-node115-alt-deque-map-drop-51b5450/verify.py
