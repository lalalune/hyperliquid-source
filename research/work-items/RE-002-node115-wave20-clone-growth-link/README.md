# RE-002 · Wave 20 B RawVec, VecDeque and Drain

Static target Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [independent results](linked-comparison.json) cover five FDEs
and 606 bytes. The [finite results](finite-comparison.json) add 33
FDEs with 20,021 bytes after 322,041 full-body trials. They depend
on caller equality to select between layouts.

| Scope | FDEs | Raw equal before | After | Basis |
|---|---:|---:|---:|---|
| RawVec grow_one | 3 | 283 | 300 | nearest complete finish_grow |
| RawVec reserve | 1 | 132 | 142 | nearest complete finish_grow |
| VecDeque grow | 1 | 152 | 164 | nearest grow_one, one GOT slot |
| VecDeque grow | 11 | 1,461 | 1,592 | 218 trials |
| Drain drop | 2 | 226 | 234 | 4 trials |
| VecDeque clone | 20 | 17,251 | 18,195 | 321,819 trials |

## Method

Use the original Wave 20 B harness and input records from
`89c90ff4a905403e50b34e2b739516c263c65c4d`, Rust 1.95.0 release
ThinLTO, with tools and earlier packets based on
`1be086991fa0c2cfed7c72961074473ba3140f56`. Exclude 0x57fe7a0,
a witness in the [growth replay](../RE-002-node115-vecdeque-growth-link/).
Check the entire source section, symbol, aliases, FDE extent and
compiler field geometry. Only the compiler's zero PLT32 and
GOTPCREL operands receive signed 32-bit values. No comparison mask
is used. [Replay](rebuild.py) never copies a measured operand.

* Resolve named allocator, memmove, memcpy, handle_error and unwind
  bindings using the earlier growth analysis. Match complete
  finish_grow, wrap_copy and cleanup helper sections first. The
  closest matching finish_grow is unambiguous for four lower
  callers. Those predictions, once verified, can support the upper
  growth callers. At 0x4561930 the nearest exact grow_one has one
  RELATIVE GOT slot. Multiple slots for identical helper code
  prevent extending that inference generally.
* For other grow calls include GOT entries only for whole matching
  grow_one helpers. Compare the original specialization with
  alternative compiler wrappers that pass the same size in r9d and
  vary alignment in r8d. Require identical surrounding compiler
  bytes and relocation records. The original helper fails once at
  0x455df30. Its 32-byte element helper passes alignment 1 while the
  successful specialization passes 8.
* For two drain calls, consider 73 join_head_and_tail_wrapping
  specializations with identical original unlinked sections and
  field shape. Link their two calls to one fully verified wrap_copy
  each. Two full join FDEs remain. The original specialization does
  not resolve either caller. These two assignments are finite.
* For clone, screen disjoint FDEs preceding the caller by up to
  16 MiB. Verify two alternating malloc and memcpy calls, a Rust
  Location for core/src/iter/adapters/enumerate.rs line 141, the
  addition-overflow panic and one or two handle_error references.
  There are 44 such candidates of length 480 through 864. Try fold
  before try_fold by address, requiring one error reference for
  try_fold. Separately require three sdallocx references in load,
  tail-jump, load order for cleanup candidates within the preceding
  MiB and 256 through 304 bytes long. There are 20 candidates.
  Use complete reserve helpers within 4 MiB. The baseline nearest
  reserve fails twice. Three cleanup bodies differ from the named
  compiler specialization. Repeated fold and cleanup calls each
  share one symbol binding. The bounded ranges and roles here are
  empirical hypotheses about this artifact.

An initial lookup missed the addition panic because it is an
identical source of overflow_panic::add in the standard library
census. Replay requires that explicit alias and checks its original
body. Unnamed section references required resolving local section
indices including cold code. The output stores both the exact
compiler symbol and the relocation-section owner for helper aliases.
No unverified attribution of app types or coverage of extra helper
FDEs follows from these tests.

## Replay and controls

```sh
p=research/work-items/RE-002-node115-wave20-clone-growth-link
CARGO_BUILD_JOBS=1 python3 -B "$p/rebuild.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest discover -s tests -p test_wave20_unattributed_b_115.py -v
```

Use `--evidence-root` for a separate Wave 20 work-items directory
and `--deps` for saved Wave 20 B release/deps objects. The recorded
runs used separate locked object trees, Python 3.14.10, GNU objdump
2.47, GCC 16.2.1 and Ubuntu GCC 13.3.0. Both yielded identical
[linked code](linked-code.bin), [finite code](finite-code.bin) and
reports. Each record identifies the original ID, archive offset,
length, source and output SHA-256. Substituting the memcmp slot for
one symbol at a time failed all 98 controls, changing 14 and 497
bytes in aggregate in the two groups. No captured execution,
full dependency or whole-ELF equivalence is claimed.
