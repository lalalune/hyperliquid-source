"""Node #115 arena aligned allocation (0x605d7b0) with its slow path (0x605d6c0).

Models, literally as written, the RocksDB-arena-shaped allocator pair found
in the node #115 binary:

* ``allocate_aligned(size, quantum, logger)`` -- window 0x605d7b0:
  when the gate field (+0x8d8) is set, the quantum is nonzero and the size
  is nonzero, the size is rounded up to a multiple of the quantum and a
  fresh block is requested from the grow callee (0x605d000).  A nonzero
  grow result is returned at once with no cursor update.  On a zero grow
  result the failure is reported (level 2, format
  "[%s:119] AllocateAligned fail to allocate huge TLB pages: %s", file
  "memory/arena.cc") and the window falls back to the bump path below.
  Otherwise -- gate clear, quantum zero, or size zero -- the bump path
  runs directly: the cursor (+0x8c8) is aligned up to 16 bytes, the
  aligned pointer is returned, and cursor/remaining (+0x8d0) advance by
  size plus the alignment padding.  If the remaining space cannot cover
  size plus padding, the window tail-jumps to the slow allocator with
  consume flag 1.

* ``slow_allocate(size, consume)`` -- window 0x605d6c0:
  if size exceeds (block hint at +0x810) >> 2, the big-path counter
  (+0x8b8) increments and the block callee (0x605d3c0) is tail-jumped
  with (object, size); its return is the result and no cursor fields
  are installed.  Otherwise the gate field (+0x8d8), when nonzero, is
  passed to the grow callee; a nonzero grow result installs the block,
  a zero grow result reloads the block hint and falls through to the
  block callee with (object, block hint).  Installation sets remaining (+0x8d0) to hint minus size; with consume
  set, cursor (+0x8c8) is block start plus size, end (+0x8c0) is block
  start plus hint, and block start is returned; with consume clear,
  cursor is block start, end is block start plus remaining, and block
  start plus remaining is returned (``add %rdx,%rax`` at 0x605d757).

Callees 0x605d000 (grow/new block), 0x605d3c0 (block allocation),
0x5fceda0 (report), 0x61d1f30 (error-string construction),
__errno_location, sized operator delete and basic_string::_M_dispose
are by contract: they are injected as hooks, never reimplemented here.
The landing-pad behaviour is modelled too: if the error-string build
or the report raises, a constructed temporary string is disposed and
the exception propagates (the binary stub at 0x605d786 disposes the
string at rsp and resumes unwinding via _Unwind_Resume).
"""


def _getattr_strict(value, name, *args):
    """getattr(value, name[, default]) refusing an empty computed name.

    A computed attribute name that silently collapsed to "" never
    identifies a real attribute: getattr(obj, "", default) returns
    the default, indistinguishable from a legitimately missing
    attribute, so a stripped field name or empty marker is masked
    as "absent" and surfaces far downstream. Reject an empty str
    name; every other call delegates unchanged, including the
    optional default.
    """
    if isinstance(name, str) and not name:
        raise ValueError("getattr name is empty; refusing silent default on %r" % (value,))
    return getattr(value, name, *args)


ALIGNMENT = 16

# Native widths: size/quantum and every arena field are qwords
# (cmpq $0,0x8d8(%rdi) at 0x605d7d4, test %rdx/%rsi, mov 0x810/
# 0x8c8/0x8d0 qword loads, addq $1,0x8b8), so arithmetic wraps
# mod 2**64; the slow window's consume flag is read as one byte
# (mov %edx,%r13d then test %r13b,%r13b at 0x605d713).
MASK64 = (1 << 64) - 1


def _exact(value, name):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value


def _u64(value, name="value"):
    return _exact(value, name) & MASK64


def _slot(obj, name):
    """Read a modelled field slot; a slot deleted after
    construction is a clean refusal, not a raw AttributeError
    part-way through a window."""
    try:
        return _getattr_strict(obj, name)
    except AttributeError:
        raise ValueError("missing slot %r" % name)


def _hook(hooks, name):
    """Resolve a callee hook at its call site: a missing slot or
    a non-callable hook refuses cleanly instead of crashing raw
    after earlier fields were already read or written."""
    hook = _slot(hooks, name)
    if not callable(hook):
        raise ValueError("hook %r is not callable" % name)
    return hook


REPORT_FORMAT = "[%s:119] AllocateAligned fail to allocate huge TLB pages: %s"
REPORT_FILE = "memory/arena.cc"
REPORT_LEVEL = 2

# Field offsets within the arena object, as observed in the windows.
OFF_BLOCK_HINT = 0x810
OFF_BIG_COUNTER = 0x8B8
OFF_END = 0x8C0
OFF_CURSOR = 0x8C8
OFF_REMAINING = 0x8D0
OFF_GATE = 0x8D8


class TempString:
    """A temporary error string built from errno.

    ``data`` is the readable text, ``data_ptr`` the buffer address and
    ``aux`` the field at object +0x10.  ``is_sso`` marks the case where
    the data pointer equals the object's own +0x10 buffer, in which
    case the binary frees nothing after the report.
    """

    def __init__(self, data, data_ptr, aux, is_sso=False):
        self.data = data
        self.data_ptr = data_ptr
        self.aux = aux
        self.is_sso = is_sso


class Hooks:
    """Callee hooks.  Tests inject fakes; production use never runs here."""

    def __init__(self, grow=None, new_block=None, report=None,
                 errno=None, build_string=None, dispose=None,
                 sized_delete=None):
        self.grow = grow
        self.new_block = new_block
        self.report = report
        self.errno = errno
        self.build_string = build_string
        self.dispose = dispose
        self.sized_delete = sized_delete


class Arena115:
    """The arena object state plus the two windows' behaviour."""

    def __init__(self, cursor=0, remaining=0, end=0, gate=0,
                 block_hint=0, big_counter=0, hooks=None):
        self.cursor = _u64(cursor)
        self.remaining = _u64(remaining)
        self.end = _u64(end)
        self.gate = _u64(gate)
        self.block_hint = _u64(block_hint)
        self.big_counter = _u64(big_counter)
        self.hooks = hooks if hooks is not None else Hooks()

    def allocate_aligned(self, size, quantum, logger):
        """Window 0x605d7b0: aligned allocation with huge-block first try."""
        size = _u64(size, "size")
        if _u64(_slot(self, "gate"), "gate") == 0:
            return self._bump(size)
        quantum = _u64(quantum, "quantum")
        if quantum == 0 or size == 0:
            return self._bump(size)
        # div %rdi / imul %rdi,%rsi: the rounding wraps mod 2**64.
        rounded = _u64(((size - 1) // quantum + 1) * quantum)
        hooks = _slot(self, "hooks")
        block = _u64(_hook(hooks, "grow")(self, rounded), "grow result")
        if block != 0:
            return block
        # Resolve the report-path callees before the string is
        # built, so a missing slot refuses before any report
        # effect lands; sized_delete stays unread on the SSO arm.
        build_string = _hook(hooks, "build_string")
        errno = _hook(hooks, "errno")
        report = _hook(hooks, "report")
        dispose = _hook(hooks, "dispose")
        tmp = None
        try:
            # 0x605d8c5: mov (%rax),%esi loads a 32-bit dword errno before
            # calling 0x61d1f30 (build_string).
            err_val = _exact(errno(), "errno") & 0xFFFFFFFF
            tmp = build_string(err_val)
            data = _slot(tmp, "data")
            is_sso = _slot(tmp, "is_sso")
            # The temp is a basic_string: its data is exact text
            # and is_sso is the exact pointer-equality outcome
            # (data_ptr == object + 0x10), not a truthy spelling.
            # is_sso=1 or "false" otherwise silently skips the
            # sized delete of a heap buffer, and a non-text data
            # reaches the report's %s detail slot unchecked.
            if type(data) is not str:
                raise ValueError("temp string data must be exact text")
            if type(is_sso) is not bool:
                raise ValueError("temp string is_sso must be exact bool")
            report(REPORT_LEVEL, logger, REPORT_FORMAT,
                   REPORT_FILE, data)
        except BaseException:
            if tmp is not None:
                dispose(tmp)
            raise
        if not is_sso:
            sized_delete = _hook(hooks, "sized_delete")
            # data_ptr is the qword buffer address handed to
            # operator delete, read at the same native width as
            # aux: bool/float/str spellings must not reach it.
            data_ptr = _u64(_slot(tmp, "data_ptr"), "data_ptr")
            sized_delete(data_ptr, _u64(_u64(_slot(tmp, "aux"), "aux") + 1))
        return self._bump(size)

    def _bump(self, size):
        """The 16-byte-aligned bump path shared by both entry routes."""
        size = _u64(size)
        ptr = _u64(_slot(self, "cursor"), "cursor")
        pad = (-ptr) % ALIGNMENT
        # lea 0x0(%rbp,%rcx,1),%rsi: size+pad wraps mod 2**64
        # before the unsigned remaining compare.
        needed = _u64(size + pad)
        remaining = _u64(_slot(self, "remaining"), "remaining")
        if remaining < needed:
            return self.slow_allocate(size, consume=1)
        self.cursor = _u64(ptr + needed)
        self.remaining = _u64(remaining - needed)
        return _u64(ptr + pad)

    def slow_allocate(self, size, consume):
        """Window 0x605d6c0: block install, or the big-path tail jump."""
        size = _u64(size, "size")
        # test %r13b,%r13b at 0x605d713: only the low byte decides.
        consume = _exact(consume, "consume") & 0xFF
        block_hint = _u64(_slot(self, "block_hint"), "block hint")
        hooks = _slot(self, "hooks")
        if size > (block_hint >> 2):
            # Validate the counter slot and the callee before the
            # increment lands, so a refusal leaves the counter
            # untouched; the increment still precedes the call.
            big_counter = _u64(_slot(self, "big_counter"), "big counter")
            new_block = _hook(hooks, "new_block")
            self.big_counter = _u64(big_counter + 1)
            return _u64(new_block(self, size), "new block result")
        gate = _u64(_slot(self, "gate"), "gate")
        if gate != 0:
            block = _u64(_hook(hooks, "grow")(self, gate), "grow result")
            if block != 0:
                return self._install(block, gate, size, consume)
            # 0x605d745 reloads +0x810 after a failed grow. The saved
            # R12 value survives the new_block call at 0x605d701.
            block_hint = _u64(_slot(self, "block_hint"), "block hint")
        block = _u64(_hook(hooks, "new_block")(self, block_hint),
                     "new block result")
        return self._install(block, block_hint, size, consume)

    def _install(self, block, hint, size, consume):
        block = _u64(block)
        # A null block is a failed allocation, not a block to
        # install: the grow arm already treats a zero result as
        # failure, but a zero new_block result reached here and
        # installed cursor/end/remaining around address 0, so the
        # next bump handed out a near-null pointer. Refuse before
        # any field write; the big-path tail jump, which installs
        # nothing, still passes a null result through.
        if block == 0:
            raise ValueError("cannot install a null block")
        hint = _u64(hint)
        size = _u64(size)
        # The installed block spans [block, block + hint) and must
        # hold the size-byte allocation: a hint below the size (the
        # grow arm installs the gate value as the hint, so a gate
        # below the request reaches here) wraps remaining to nearly
        # 2**64 and parks the cursor past the block end, and a
        # block whose span wraps the address space installs an end
        # below the block start. Neither spelling is a block any
        # allocator can hand back; refuse before any field write.
        if size > hint:
            raise ValueError("installed block is smaller than the allocation")
        if block > MASK64 - hint:
            raise ValueError("installed block span wraps the address space")
        self.remaining = _u64(hint - size)
        if _exact(consume, "consume") & 0xFF:
            self.cursor = _u64(block + size)
            self.end = _u64(block + hint)
            return block
        # 0x605d750..0x605d769: mov %rax,0x8c8(%rbx); add %rdx,%rax;
        # mov %rax,0x8c0(%rbx); ... ret -- returns block + remaining.
        self.cursor = block
        self.end = _u64(block + self.remaining)
        return self.end
