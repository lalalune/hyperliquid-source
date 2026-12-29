"""Model of node #115 routine 0x60d4f70: the guarded
mem-mapping release.

The routine (FDE 0x60d4f70..0x60d4f91, 33 bytes) is the
callee the merged destructor-pair packet
(RE-001-destructor-pair-115, PR #2133) called the
"element destroy" and cited by contract only, listing
"the internals of the element destroy 0x60d4f70" among
its unknowns. This model pins the routine's own
instructions end to end.

Signature: rdi = a pointer to a 16-byte pair:

    pair +0x00  mapping pointer (ptr)
    pair +0x08  mapping length in bytes (length)

What the routine does, in its own instruction order:

  1. It loads ptr = [pair +0x00]. If ptr == 0 it returns
     at once: the +0x08 word is never read, no call is
     made, and rax holds 0 (the loaded pointer) on return.
  2. Otherwise it loads length = [pair +0x08], moves ptr
     into rdi and length into rsi, and tail-jumps to
     munmap through the PLT stub at 0x63f0c00 (GOT slot
     0x64ee250, R_X86_64_JUMP_SLOT munmap@GLIBC_2.2.5).
     munmap's return value reaches the caller in rax
     unchanged; the routine adds no instruction of its
     own after the jump.

The routine writes no memory at all: the pair is not
zeroed, stored into or otherwise modified on either
path (the move-assignment caller at 0x60d4fb5 zeroes
its source pair itself, after calling). It has no
stack frame, no stack canary, no LSDA and no landing
pad; the only external transfer is the munmap tail
jump. The pair pointer itself is never null at any
census call site (every caller passes an object member
or a walking array pointer); the routine would fault
on a null pair pointer, which is outside its contract.

Identity (provenance only, not claimed from this
packet's own evidence): the RE-002 vendor census
identifies this FDE as rocksdb::MemMapping's
destructor (librocksdb-sys 0.11.0+8.1.1, published-
crate rebuild match 30/33) -- a {pointer, length}
mapping descriptor whose destructor unmaps a non-null
mapping, which is exactly the layout and behaviour
pinned here from the binary.

Census (this packet): 11 direct call sites, no tail
jumps, no stored-qword or RELATIVE-addend references
to the window start anywhere in the file. The sites
sit in five containing FDEs; see the packet's
callers.tsv for the site-by-site argument setup.

Callee contract (body not claimed by this packet):
  * munmap(ptr, length): called at most once, only on
    the non-null path, as a tail jump, with the pair's
    two words as its arguments; its return value is
    the routine's rax on that path. Every census call
    site ignores rax (the routine is void at source
    level).

Memory interface: `mem` is a bytearray addressed by
absolute address minus MEM_BASE (MEM_BASE = 0 in the
model's own coordinate system; callers translate).
The callee is supplied as an `env` object with a
munmap(ptr, length) callable, so the tests and the
differential answer it with a recording stub.
"""


def _rd64(mem, addr):
    if addr < 0 or addr + 8 > len(mem):
        raise ValueError("qword read outside model memory")
    return int.from_bytes(mem[addr:addr + 8], "little")


def mem_mapping_release(mem, pair, env):
    """Run the guarded mem-mapping release 0x60d4f70
    against the model memory.

    `pair` is the address of the 16-byte {ptr, length}
    pair. On the null-pointer path no callee runs and
    the result is 0; on the non-null path
    `env.munmap(ptr, length)` runs once as a tail call
    and its return value is the result. The model
    writes no memory, mirroring the routine.
    """
    if type(pair) is not int:
        raise ValueError("pair address must be an exact integer")
    # The pair address arrives in rdi, a qword: bits above bit 63
    # in a Python spelling cannot address a different pair, so a
    # wide spelling reads the masked pair (and a wide negative
    # spelling wraps the same way) instead of faulting outside
    # model memory for an address the register never held.
    pair &= (1 << 64) - 1
    # Exact buffer types only: a bytes/bytearray subclass can
    # lie through __len__/__getitem__ about the pair words, so
    # munmap would be called on a pointer/length that are not
    # the pair's +0x00/+0x08 qwords. Identity, not tuple
    # membership: `type(mem) in (...)` compares with ==, so a
    # non-buffer class whose metaclass __eq__ answers True for
    # bytes passes membership and its __bytes__ then supplies
    # crafted pair words to the munmap call.
    if (type(mem) is not bytes and type(mem) is not bytearray
            and type(mem) is not memoryview):
        raise ValueError("mem must be a bytes-like buffer")
    # A strided memoryview compacts under bytes() and a
    # multi-dimensional one flattens, so the pair qwords
    # would be read from compacted offsets -- a nonzero
    # pointer word can compact to the null arm and skip the
    # munmap. Only a contiguous 1-D view spells model memory
    # (a wide-element one still reads as its storage).
    if type(mem) is memoryview and (mem.ndim != 1
                                    or not mem.c_contiguous):
        raise ValueError("mem must be a bytes-like buffer")
    # Normalize so a multi-byte-format memoryview reads as its
    # underlying bytes; the length word stays unread when the
    # pointer word is null.
    mem = bytes(mem)
    ptr = _rd64(mem, pair)
    if ptr == 0:
        return 0
    length = _rd64(mem, pair + 0x08)
    # The descriptor spells the half-open range [ptr, ptr+length)
    # in a 64-bit address space: a range whose end wraps past
    # 2**64 (or exactly onto it, wrapping the end to 0) is not a
    # mapping munmap can release, so refuse it before the call
    # instead of handing the callee a wrapping range.
    if length and ptr + length >= (1 << 64):
        raise ValueError("mapping range wraps the address space")
    munmap = getattr(env, "munmap", None)
    if not callable(munmap):
        raise ValueError("env must supply a callable munmap")
    result = munmap(ptr, length)
    # munmap's rax is a native integer; a bool/int-subclass
    # stub result must not alias it. Read it at qword width:
    # an oversized spelling wraps and -1 reads as the all-ones
    # rax pattern the caller actually observes.
    if type(result) is not int:
        raise ValueError("munmap result must be an exact integer")
    return result & ((1 << 64) - 1)
