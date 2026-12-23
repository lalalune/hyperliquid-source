# RE-012 · #3921 · Three read closures that own a DEX name (near miss)

Component `info-api`. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; addresses are linked ELF VAs. **No window is claimed.** The harness gets close to these
closures but does not reproduce them. This packet records how close it gets, and where the first difference is.

## Observed in #115

| Closure | Extent | Calls from the lock scope | Reader | Request |
|---|---|---|---|---|
| 0x2a44610 | 0x2a44610..0x2a44f34 (2,340 B), LSDA 0x25258c | 0x29c3c4b, 0x29c43ec (0x29c3bc0) | 0x297b8c0 | perpDexLimits |
| 0x2a48550 | 0x2a48550..0x2a48e74 (2,340 B), LSDA 0x252884 | 0x29b13eb, 0x29b1b8c (0x29b1360) | 0x297bfa0 | perpAnnotation |
| 0x2a54310 | 0x2a54310..0x2a54c34 (2,340 B), LSDA 0x253208 | 0x29b56eb, 0x29b5e8c (0x29b5660) | 0x297b760 | meta by DEX name |

- The three bodies are identical outside call targets and rip-relative displacements (`verify.py`). The
  lock scopes that call them are registered as foundation "lock scope with owned capture" windows. The request
  names follow the [query map](../RE-015-node115-info-api-query-map/README.md).
- Each closure has the same lock read path as the six closures of
  [RE-012-info-profiled-reply-reads-115](../RE-012-info-profiled-reply-reads-115/README.md): clock reads, the
  reader-writer lock at context +0x6a8, the tracking sentinel at +0x128, the sample flag, the writer-overlap
  recorder and the 3-second report check.
- The closure receives its captures by pointer: a 24-byte owned string at +0, the lock context at +0x18 and the
  24-byte call site behind the pointer at +0x20.
- Both paths call the reader (+0x1a4, +0x59c) with the string as its first argument and the context word at
  +0xb00 as its second. The string is consumed there: after the call a drop flag is set, and only the unwinding
  paths free the string (sdallocx at +0x903) when the flag is clear.
- The reader result is 0x70 bytes. Four cleanup calls at +0x823, +0x83b, +0x856 and +0x870 go to three
  distinct destructors with the same code per closure. For 0x2a44610 these are 0x29ea8e0, 0x29e4f80 (twice) and
  0x29e76f0, the perpDexLimits result destructor of
  [RE-012-i3921-perp-dex-limits-result-drop](../RE-012-i3921-perp-dex-limits-result-drop/README.md) and its
  copies.

## The harness and its result

`harness/` reuses the lock path of the profiled-read harness unchanged (`#[path]`), with a lock scope that
moves a `String` into the closure and the closure that moves it into the reader:

    scope(id, move || lock.compute_read(|g| perp_dex_limits(dex, &g.chain), *site))

The result types are 0x70-byte `Result<_, ActionError>` stand-ins (myinner from RE-015 batch 11).
`parking_lot` is 0.12.5: 0.12.3 of the target is not in the offline crate cache of the build host.

| Build (offline.log) | 0x2a44610 | 0x2a48550 | 0x2a54310 |
|---|---:|---:|---:|
| #115 | 2,340 | 2,340 | 2,340 |
| harness as committed | 2,394 | 2,457 | 2,457 |
| the timed closure reaches the tracking state through `&self` instead of a captured `&self.tracking` | 2,394 (same bytes) | | |
| lock path in a separate crate | 2,397 | | |
| same, without `#[inline(always)]` | 2,397 | | |
| same, `#[inline]` instead of `#[inline(always)]` | 2,369 | | |
| lock path in the same crate, `#[inline]` instead of `#[inline(always)]` | 2,375 | | |

The variants were built once as extra functions of the same crate and are not kept.

**First difference (+0x14).** #115 copies the owned string and the lock reference together into one 32-byte
stack object (+0x160..+0x180) at entry. It passes the reader a pointer into that object, the same one on both
paths, and keeps separate copies of capacity and pointer for the drop flag. The harness splits the string into
three separate stack slots. Before each reader call it rebuilds the string in a temporary and passes that. All
later differences follow from the different frame (0x228 against 0x1f8 bytes). The two other closures are larger
in the harness because their small result destructors are inlined into the cleanup paths; in #115 all three call
them out of line.

## Unknown

- Which source form keeps the moved string in place. The 32-byte object matches the layout of a closure that holds
  the reader closure (the string) and a reference to the lock. Neither capturing the lock instead of its tracking
  field nor moving the lock path to another crate reproduced it.
- The reader result types beyond size, and the request types of 0x2a48550 and 0x2a54310.

## Reproduce

    p=research/work-items/RE-012-node115-owned-name-reads
    python3 -B "$p/verify.py"              # #115 facts above, no build
    python3 -B "$p/verify.py" --explore    # rebuild with cargo +1.95.0 and compare each closure
    python3 -B -m unittest tests.test_info_api_owned_name_reads_115
    (cd "$p" && sha256sum -c MANIFEST.sha256)
