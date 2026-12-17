# RE-001 #3906 foundation — does the filtered Vec loop match node #115?

Linux x86-64, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 550e771f1350443eb80cad224504acd5e75fd6bd.

## Evidence

Change types: non-ui

Proof of change: collector-growth retained a 560-byte negative with five
iterator calls. The complete FDE at ELF VA 0x5b80ea0..0x5b810ce now
matches a compiled Rust alloc Vec::spec_from_iter specialization. The
builder's call at 0x4d55b90 is the only direct E8/E9 candidate in .text.
The target stores a reference to input +72 at stack +176. The row
helper dereferences twice before testing the tracker discriminant
(parent instructions.tsv, 0x5a327b4..0x5a327ba). Hits::next borrows
the tracker capture through a local reference and uses set find_map.
A miss after allocation branches at 0x5b80ff7 straight to the iterator
call setup at 0x5b80fd0. A successful append instead goes through
0x5b80fc4 to refresh the borrow. Using set iteration directly and a
rustc LLVM inline threshold of 100 keeps the map iterator out of line.
The original compiler options and source type names are unknown.

Runtime logs: offline.log has the xref, FDE, complete target bytes,
compiler commands, ten object relocations, linked internal call
destinations and boundary runs. Two rustc builds match 522/558 raw and
558/558 with only signed destination minus next PC placement. No masks.
All 558 individual low-bit changes and ten redirected operands fail.
records.json gives decoded offsets into compiler.hex. Propose one
rust-alloc dependency window at 0x5b80ea0, subject to deduplication.
No helper identity inferred. In particular the linked iterator is
502 bytes versus 534 and hit is 104 versus 568. The probe unwraps
successful inputs. Panic, allocator and unwind behavior remain open.
No captured execution or gate change. Next compare the builder's
80-byte move and sort capture.

## Reproduce

Test results: Each new executable checked 16 hit counts with missing
keys against Trackers::collect_keys and explicit key, quotient and
capacity expectations including 4/5 and 64/65. Run from repository
root with collector-growth's locked offline dependencies cached and
the versions in offline.log. The two growth directories may reuse
dependencies. The probe objects always build in new temporary directories.

```sh
d=research/work-items/RE-008-node115-latency-ema-projection/collector-hits
rustfmt --edition 2021 --check "$d/hits.rs"
python3 -B "$d/check.py" | diff - "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```
