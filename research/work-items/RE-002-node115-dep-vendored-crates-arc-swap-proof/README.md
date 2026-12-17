# RE-002 #3929 • arc-swap caller and source discrimination

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Which users reach the debt protocol, and does the registered 1.7.1 match distinguish that release?
All addresses below are ELF virtual addresses in hex. Base reviewed at
`55710c1d70090f32f07ae1040f0c28e1297a34e4`. Only this packet changes.

## Observations

The vendor inventory names fast, helping and list in src/debt. Build provenance
reports three occurrences starting at file offset 432da3, version absent.
Rechecking the ELF yields three full paths and nine R_X86_64_RELATIVE-backed
location records with matching lengths. offline.log gives all eleven RIP references
in the selected bodies and the line/column pairs. Neither catalogue seeds nor
path names supplied function boundaries. The verifier checks 15 existing
catalogue body hashes and extents against the indexed .eh_frame records,
decodes the entire ranges and follows direct branches, call fallthrough and
one checked jump table. This is a structural CFG, without proving feasible
inputs or unwinding. The cleanup call at 14574f8 is decoded separately.

* The catalogue identifies log4rs log, flush and enabled. At 4740342,
  474064e and 4740721 each calls 474fb00 with the address of a stack word
  containing [rdi]+16. init_config at 474f6c9 also passes a saved pointer
  plus 16. The wrapper tail-jumps at 474fc0a or calls at 474fc59 into
  474eb40. The latter scans eight slots for 3, exchanges the selected
  word and rechecks the pointer. Seven checked additions branch to
  474ede3, referencing fast.rs 50:21 and the core add overflow helper.
* Two drop paths call 474fcb0, which calls 474f800 on both arms. At
  474f8b2 the signed offsets at 7dfa7c select four targets by control
  bits 0–1. Tag 2 enters 474f920 and compares [rbp+0x50] with rdx.
  Inequality branches away to 474fa10. Equality reaches the reader
  wrapper at 474f944. This fits the replacement load in helping.rs.
  Tag 3 leads to the invalid-control block referencing helping.rs 299:22.
* The wrappers and both debt operations share list state through GOT
  64dfc48 where checked (Node::get, both wrappers and pay_all). The
  relative relocation gives 64ffe48. Both fallback paths call 1457500
  and 14574a0 via GOT. The 93-byte LocalNode drop has four disp32
  fields at offsets 52,59,74,89. They point to integer 1, list.rs
  117:9, the same assert_failed helper as the load and TLS destructor,
  and the _Unwind_Resume PLT entry. Its runtime binding remains external.
  Redirecting the get call operand to the drop slot in memory fails
  the edge check independently of the file hash.

## Rebuild and limits

The wave2 census w2a Cargo.lock pins arc-swap 1.7.1 for that experiment.
The probe uses MIT-licensed public releases (MIT OR Apache-2.0), pinned
by archive hashes in verify.py, without optional features. It instantiates
ArcSwap<String> as a generic test case. The target payload is unknown.
Rustc 1.95.0, edition 2018, opt-level 3 and consumer ThinLTO are replay
choices. The earlier catalogue already qualifies these windows.

Both 1.7.0 and 1.7.1 satisfy all nine source coordinates and reproduce
77/77 non-relocation drop bytes (78/93 raw). With overflow checks on,
both yield identical load section bytes before linking. Comparing probe
[0x16,0x10e) to [474eb59,474ec51) gives 240/248 raw and 220/220 outside
seven rel32 branch operands. These are internal control transfers, not
linker relocations. Each goes to the corresponding overflow block
(probe +0x27d, target 474ede3). The log retains every difference and mask.
Overflow checks off remove the probe's add-overflow relocation. This
supports checked arithmetic here only. Whole load sizes differ (663
checked or 567 unchecked versus 723). Node::get differs too (244 versus
208). The standalone non-LTO 1.7.1 object initially gave 224 for get.
No unique release, fork status, exact flags, private caller types,
complete relocation closure or node equivalence follows. No new window
or gate credit. A next discriminator would be a reachable use of code
that differs between the two releases.

## Evidence

- Change types: non-ui
- Test results: Linux AMD64, Python 3.12.3, GNU ar 2.42. Run from root with the indexed checkout. The default verifier needs no crate downloads.
- Proof of change: the caller, table, helper and two-release checks above extend the existing catalogue comparisons.
- Runtime logs: offline.log is raw static analysis and public-source build output. No captured execution.

```sh
P=research/work-items/RE-002-node115-dep-vendored-crates-arc-swap-proof
make doctor
make verify
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 "$P/verify.py"
# Prepare public inputs once if missing. The verifier checks both pins before extraction.
mkdir -p work/arc
for v in 1.7.0 1.7.1; do
  test -f "work/arc/$v.crate" || curl -fsSL "https://static.crates.io/crates/arc-swap/arc-swap-$v.crate" -o "work/arc/$v.crate"
done
python3 "$P/verify.py" --build >work/arc/replay.log
diff -u "$P/offline.log" work/arc/replay.log
```
