# RE-002 #11363 Chrono fractional writer dispatch

Foundation, Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision b6882fba2cce283677274d5d055de5b84717b43d.

## Evidence

Change types: non-ui
Test results: Two ThinLTO builds agreed on the entire writer object. All 24 complete FDE bodies (2,508 bytes) match after GOT placement. Six previously unregistered 96-byte .rela.dyn ranges match raw.
Runtime logs: records.json contains the symbol and relocation dumps, original link bytes, placed bytes, FDE coordinates, table contents and rejected link. linked.hex contains only the six new ranges in windows order.
Proof of change: The 18 calls in chrono-fraction-output left the receiver open. Rechecking their RIP-relative RSI operands identifies six tables. The first at 0x63fc0b0 dispatches to drop 0x150c570, write_str 0x14fca90, write_char 0x14fc980 and write_fmt 0x150bab0. The last method takes the address of this same table and jumps through 0x64df6f0 to 0x1680500. Both append paths call 0x14cac50 for growth. The other five groups have the same structure.

## Reproduce

From the repo root use Python 3.12.3, rustc 1.95.0, bundled rust-lld 22.1.2 and GNU binutils 2.42. Supply the existing release dependency directory containing tikv_jemallocator (rlib hash in records.json, upstream license retained). The locked foundation-time-errors build is another way to provision the allocator, with potential dependency hash differences. Only compilation and static ELF reads occur.

```sh
make fde-index
p=research/work-items/RE-002-node115-data-objects/chrono-writer-relocations
python3 "$p/replay.py" work/target/assets-fees-book-jem/release/deps > work/writer.json
cmp work/writer.json "$p/records.json"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Implementation and comparison

glue.rs uses the Rust String coercion to dyn fmt::Write. A second reserve instantiation for u64 retains generic growth arguments. A standalone optimized String library instead yielded 24/97/259/19 bytes versus 21/108/270/19 expected. replay.py records all flags and places the complete method sections at hypothesized target FDE starts. rust-lld -shared -Bsymbolic resolves the table, methods and reserve calls. Its first four dynamic records are compared without masks, using the target relocation index only to locate the range. The three external GOT references per group use the linked symbol slots to recompute disp32 at target GOT addresses. memcpy is a dynamic import. The other two slots resolve to 0x635de30 and 0x1680500. Each placed method spans the complete target FDE. Cross-linking group one at the sixth table leaves all 48 table bytes equal but changes every relocation. Both endpoint flips fail on every window.

## Results and limitations

Propose only the six records.json windows (576 bytes) for controller review. The tables are already registered. The joint match supports a String writer even where another serializer emits identical write_str code. It cannot uniquely identify the original source type. Addresses are placement inputs, with no claim of whole-link layout, transitive allocator closure or gate completion. Next check other tables against the complete self-referencing writer group.
