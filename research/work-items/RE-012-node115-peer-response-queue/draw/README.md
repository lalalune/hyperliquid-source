# RE-012 #3927 · Where do appended keys go?

Linux x86-64 node-runtime #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working base 45f7ae21fb6ff961788b1c13e01143f1d6a032cb.
Independent MIT source src/node115-peer-queue/{lib,draw}.rs, existing Cargo.lock.

## Evidence

Change types: non-ui

Proof of change: The previous dispatch adapter ended at append. The new
draw_with consumes that same deque, shuffles all remaining entries each
pass and returns the key for the current-key store. No sampler is assumed
beyond successful inclusive draws. None denotes entry to the empty route.

The caller saves RSI at [rsp] (0x2cc1171). On the initialization path
0x2cc202b reloads it into r15. At 0x2cc20a7 r13 becomes state+0xb8.
After 0x2360050 the two leading words go there, head +0xc8 is zero,
length +0xd0 comes from the third result word. The jump to 0x2cc48a0
joins the continuation after the earlier response append via r13
(0x2cc6a39). On normal cleanup and ready delay poll (AL zero) the
three selected exits at 0x2cc6ccd/6cda/6d20 return there without writing
r13. This relies on preserved registers and the queue invariant at
append. No proof of all indirect resume paths or pending scheduling.

0x2cc4934 skips swaps below length two. Otherwise the range record at
rsp+0x140 holds zero, descending index and zero byte. 0x2933ec2..ed1
computes upper minus lower plus one. Both indices are checked against
length (distinct failure edges to 0x2cc6501/6511). Each wraps once at
capacity after adding head. Two dword stores exchange the keys. JA after
subtracting one excludes index zero. After handle release, nonzero length
at 0x2cc49e2 leads to advancing head modulo capacity, decrementing length
and storing the old head dword at state+0x108. These operations justify
the inferred VecDeque and Fisher-Yates semantics. No key endianness
conversion, uniqueness check or stable suffix is assumed.

Test results: 11 tests per profile. The physical-slot oracle compares
all legal choice sequences at every head and length for capacities 1..7,
including self swaps and singleton wrap. Also covers repeated draws
after append, duplicate keys and an invalid index panic. Eight altered
operands rejected. Bounds panic ABI, TLS, allocation, empty refill,
logging, and sampler implementation remain outside this slice.

Runtime logs: [offline.log](offline.log) includes actual readelf FDEs,
selected VA bytes (code offset VA minus 4096), versions and negative
results. [test.log](test.log) strips elapsed times. No captured execution,
emulation, masks, new compiled windows or gate proposed. On the base
make verify failed on src/node115-risk-candidate-scan/lib.rs digest,
make catalogue-check on stale README.md. Neither path changed here.

## Reproduce

From checkout root at this change, with locked offline dependencies:

```sh
p=research/work-items/RE-012-node115-peer-response-queue/draw
python3 "$p/check.py" | diff - "$p/offline.log"
bash "$p/test.sh" | diff - "$p/test.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Next recover the sampler rejection and word-consumption rules from
0x2933eb0. No native function comparison claimed for this inline loop.
