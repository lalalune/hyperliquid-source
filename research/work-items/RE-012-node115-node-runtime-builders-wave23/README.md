RE-012 node 115 node-runtime record builders and log writer, wave 23
====================================================================

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Issue #3927.
Static analysis only: the captured binary is read as data.

**Result:** 4 compiled bodies equal 4 complete node 115 FDEs, 751 bytes, outside their four-byte relocation fields.
687 bytes are outside those fields and none differ. The external destinations pair one-to-one with those of the
model, and the LSDA call-site tables are equal (the three builders have none on either side). The bodies are equal at 1, 2, 3, 4, 5, 6, 8 and 16 codegen
units (offline.log); the recorded build uses 16.

| address | bytes | role | model function | component |
|---|---|---|---|---|
| 0x5a70c20 | 149 | fresh nonce, record with variant tag 0xc4 and one flag byte, handed by value to the signer | nb::mk_c4(bool, u64, u64) | node-runtime |
| 0x5a70cc0 | 149 | the same with variant tag 0xc3 | nb::mk_c3(bool, u64, u64) | node-runtime |
| 0x5a70d60 | 188 | fresh nonce, record with variant tag 0xa8, a 20-byte value and two flag bytes | nb::mk_a8(bool, [u8; 20], u64, bool, u64) | node-runtime |
| 0x5a70f30 | 265 | formats node_logs{}/{} from an empty String and a name, passes the str to 0x1546700, the result by value to 0x1546000 | nb::log_writer(&str) | node-runtime |

What the node 115 bodies show
-----------------------------

- Each function calls the routine at 0x15064f0 through GOT slot 0x64e0a68 (an atomic counter plus chrono Utc::now;
  RE-001 lead sysroot:std by Location), keeps the returned u64, fills a 0x120-byte record on the stack and passes its
  address to 0x38d9c60 through GOT slot 0x64e6c60, forwarding its own return slot, and returns that slot in rax.
- 0x38d9c60 calls action-wire Action::is_not_exempt (0x36c3000) and chrono Utc::now; it is read here as a signer
  that consumes the record. It is not compared in this packet.
- Record layout (offsets in the record): +0x00 = 1, +0x08 = nonce, +0x10 = variant tag (0xc4, 0xc3, 0xa8),
  +0x18 = 1, +0x20..+0x38 zero, +0x38 = a caller u64, +0x40 = nonce again, +0x48.. variant payload, +0x100 = a second
  caller u64, +0x108 = 0 (a None tag; its 20-byte payload is left unwritten), +0x11d = the first (bool) argument.
  For 0xc4 and 0xc3 the payload is that bool. For 0xa8 it is 20 bytes copied from the caller (16 + 4 byte moves)
  followed by the first bool and a second bool argument.
- In 0x5a70d60 the 20-byte copy is stored before the scalar fields although it lies after them. In the model this
  follows from declaring the payload first in a struct whose odd-sized payload rustc places last; a flat repr(C)
  record (scratch build, not committed) gives the same instructions in another order (57 bytes differ).
- The three functions have no direct callers. They are reached only through GOT slots 0x64e73e8, 0x64e7400 and
  0x64e73e0, which are called from 0x2ae41e0 and 0x2cde430. External linkage is why the model puts them in a library
  crate (nb): a bin-crate copy omits the final mov rax of the return slot.

- 0x5a70f30 builds an empty String (0, 1, 0), formats node_logs{}/{} with it (alloc String Display 0x59dbfb0) and
  its &str argument (core &T Display 0x5616320) through alloc::fmt::format_inner, frees the empty String, passes the
  result's (ptr, len) to the foundation routine 0x1546700 (chrono Utc::now, path checks), hands that 0xb0-byte value
  by pointer to 0x1546000, then frees the formatted String. Its unwind paths free whichever String is live.
  The model calls std::fmt::format(format_args!(..)) directly. With format! (scratch build, not committed) the
  String passes through a block move, the capacity is kept in a callee-saved register instead of being reloaded
  before the free, and 213 bytes differ at the same length.

Method
------

model/ is a new three-crate workspace: up holds never-inlined stand-ins for the nonce source and the signer; nb holds
the three builders and the log writer; the bin calls them. It is compiled with Rust 1.95.0, release, thin LTO, overflow checks and
tikv-jemallocator 0.6.0. verify.py (the wave 22 script, docstring adjusted) copies each compiled body into bodies.bin
with its relocation fields set to zero and compares the rest with node 115; every non-relocation byte flipped by one
bit is rejected (687 controls). No byte of a body comes from the target.

What this does not show
-----------------------

- The record type, its variant names and the meaning of the tags are not recovered. Act, Inner, Pay, Flag and Peer
  are layout stand-ins chosen to give the same offsets and store order; the real record is likely an action enum
  wrapped with a nonce, but that is inference.
- The signer, the nonce routine and the two foundation routines behind the log writer are stand-ins; only their
  call signatures are compared. What 0x1546700 and 0x1546000 build (a dated log file writer, by their callees) is
  not compared here. Whether the empty String is String::new() or an inlined call returning an empty String is open.
- Which actions these are (tags 0xc4, 0xc3, 0xa8) is not traced into action-wire.

Ownership
---------

RE-001 lists the four functions as unknown (no evidence of their own, no direct caller). Their only callers,
0x2ae41e0 and 0x2cde430, are RE-001 node-runtime leads (inlined-location). The call to 0x5a70d60 at 0x2ae47b2 passes
the wallet built by 0x564a410 (hl_node.rs:493-494, registered node-runtime). The windows are registered as
first-party node-runtime.

0x5a70f30 is reached only through GOT slot 0x64e7358, called from 0x2ad4dc0, 0x2ad5020, 0x2af0660 and 0x2cbbbe0
(RE-001 node-runtime leads), from 0x2e1b6b0 (consensus, three sites) and from 0x5a62220 (child peers status log
task, gossip_rpc.rs). It lies among node-runtime code (0x5a6xxxx-0x5a7xxxx) and is registered under node-runtime;
the consensus caller shows it is shared, not consensus-owned.

Reproduce
---------

    python3 -B verify.py --check                      (committed bodies against node 115)
    python3 -B verify.py --build /path/dir --check    (also compile the model at the recorded unit count)
    python3 -B verify.py --build /path/dir --survey   (all eight unit counts)
