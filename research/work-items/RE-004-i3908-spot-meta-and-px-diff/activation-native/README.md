# RE-004 #3908 · Native activation before the perpetual price band

Assets, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 413aa1b54c4329405f4f84094f812bce936cb92d. Independent MIT Rust.
Prior semantics and immutable inputs from RE-001-mixed-tuple-threshold-115.
The post-tick caller is reconstructed in ../perp-band-admission.

## Reproduce

From repository root with rustc 1.95.0, Python 3.12, Capstone and binutils
as logged. The only executable run for the comparison is the newly built
Rust driver. The target is parsed offline.

```sh
mkdir -p work
q=research/work-items/RE-004-i3908-spot-meta-and-px-diff/activation-native
python3 -B "$q/prove.py" >work/activation.log
cmp work/activation.log "$q/offline.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Proof of change: Previously the scalar implementation lacked native layout
and compiled identity here. leaf.rs produces two full symbols. Each is
compared to the entire decoded target FDE through RET, with only local
branches. The linked driver retains both exact encodings. These are
first-party candidates for the controller in placement.json. Each hex file
contains only rustc output with offset zero. No masking or relocations.

| Caller FDE | Direct call | Callee ELF VA, exclusive end | Body | Raw |
|---|---|---|---|---|
| 0x28946b0 | 0x2894df8 | 0x2c6f290..0x2c6f2f4 | compact | 100/100 |
| 0x517a670 | 0x517adc5 | 0x55ff9e0..0x55ffa44 | compact | 100/100 |
| 0x517b760 | 0x517beb5 | 0x55ff970..0x55ff9d4 | extended | 100/100 |

Runtime logs: offline.log gives compiler flags, raw negatives, two-build
object hashes, call bytes on instruction boundaries, complete disassembly,
per-body results and sealed fixture hashes. Three distinct physical ranges,
two unique encodings. No external calls, vtables or RIP data. Business
ownership inferred from the order callers. The activation label describes
their use of AL. No original source name or time unit inferred.

## Implementation and comparison

Both views read RDI +96 as signed i32 followed by two unsigned dwords.
The other key is at +0x4294 or +0x4e04. A lexicographic win or tie
and unsigned +40 reaching +0x4228 or +0x4d98 return 2. Otherwise the
comparison uses the saturated sum of +16 and 5000. Subtracting the first
overflowing base borrows on precisely the representable sums. The cold
hint and LLVM options select code layout only. They are reconstruction
settings, with no claim about original compiler flags or path frequency.

Test results: baseline.rs builds to 87 bytes. Ordinary optimized leaf.rs
gives 88 per symbol. The selected pass sequence without extended TSP
placement produces 100 with 19 differing bytes. Full recipe gives 300/300
raw across all three targets, zero normalized-only or unmatched bodies.
The replay rejects a bit flip at every byte, shortened and extended bodies,
and the alternate layout at each target. All 17,847 sealed answers agree
including signed boundaries, equality and carry. Only AL is compared.

## Results and limitations

No full gate requested. State construction and opaque gaps are unresolved.
These bounded results do not measure the entire assets component. Next
verify the complete kind conversion at 0x25da0b0 that supplies the selector
and trigger before activation.
