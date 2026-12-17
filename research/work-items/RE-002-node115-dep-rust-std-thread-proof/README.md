# RE-002 #3929 Unix Thread::new in Linux x86-64 node #115

Target SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Worker dep-rust-std-thread. Only this packet changes. Base 8d937f7e7fdb51b859b17a612e625be1f04f3457.

## Evidence

The existing published-artifact window node115-std-5c87b50 covers
[0x5c87b50,0x5c87d4b). The original 405/507 raw agreement and all 102
difference offsets reproduce. The 31 four-byte RELA fields explain every
difference. Replaying them on the published object gives 507/507 with no
mask. Candidate for coordinator review as an upgrade to that window,
zero new extent. No registry or gate edits.

The inventory's z_vendor and z_forks directory lists contain neither std
nor rust-std. The provenance rustc 1.95.0 observation agrees with .comment.
Three relocated location records resolve to the full rustc commit
59807616e1fa2540724bfbac14d7976d7e4a3860 and library/std/src/sys/thread/unix.rs
at 49:9, 74:21 and 51:13. The last record is shared by two call sites.
The installed rust-src file inspected for interpretation has SHA-256
95920ddfd37a3864783624e0fa8df849fe919a8c5a9b733892e1bea38c0f411d.
Replay uses the Rust MIT/Apache-2.0 distributed x86_64-unknown-linux-gnu
1.95.0 libstd object pinned in offline.txt and RE-002-node115-std-census.
No fresh std compilation or copied object is required.

The verifier reads six indexed FDE headers directly from .eh_frame and
checks body hashes against the catalogue. Capstone covers 131 instructions,
17 internal branches and every RIP-relative or direct call field in the
constructor. The fixed layout comes from focused target disassembly and
readelf -Wr. For each object relocation the verifier computes destination
plus addend minus field VA, using the GOT slot for GOTPCREL and the direct
or PLT destination for PLT32. Versioned imports, RELATIVE addends, the
unwind PLT jump, cache initializer, constants and nested data pointers
are checked separately. Object symbol names and catalogue labels support
helper attribution, including an abbreviated ThreadInit label. Addresses
are target observations, so this tests a proposed link map without
predicting placement independently.

The cache at 0x64feda0 starts at one. The constructor reads and writes
this same word around dlsym for __pthread_get_minstack. A zero value
selects 0x4000. The first setstacksize failure with code 22 leads to
sysconf(30), rounding via (size + result - 1) & -result and a second
setstacksize. The failure path references the relocated invalid stack size
record. The lea at 0x5c87c19 supplies 0x5ca44a0 in RDX to pthread_create
at 0x5c87c2b. These observations support stock glibc-oriented Rust thread
creation. No local customization is needed to explain this body.

The published thread_start section is **489 bytes versus 509** in the
callback FDE. Its destination agrees with the separate TLS rebuild
catalogue entry. This proof leaves that difference open. It does not
establish helper equivalence, LSDA behavior, runtime symbol resolution,
private fork absence, exact build flags or whole-node identity.

## Offline replay

From the checkout root with the indexed target, Rust 1.95.0, Python 3.12.3,
Capstone 5.0.7, pyelftools 0.32 and GNU binutils 2.42, run

```sh
p=research/work-items/RE-002-node115-dep-rust-std-thread-proof
python3 -B "$p/verify.py" > work/thread-replay.txt
diff -u "$p/offline.txt" work/thread-replay.txt
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Two in-memory target corruptions must fail the same full comparison.
One changes the stack rounding instruction and one redirects pthread_create
to the adjacent valid dlsym slot. No captured code runs.
