"""Compare Rust v0 object names in the three map drop probes.

A different Cargo crate disambiguator can shift the byte offsets used by
later v0 backrefs, so the portable form of a name erases each crate-root
disambiguator (``Cs<base62>_`` becomes ``C#``) and respells every
backref (``B<base62>_``) with the decimal offset of its target in the
portable form.  Everything else is kept byte for byte.

That rewriting is only sound at v0 grammar positions.  The same byte
patterns occur inside length-prefixed identifiers (a function named
``xCsxyz_3y`` or ``aB_c``), where rewriting them makes distinct symbols
compare equal or crashes on a valid name, and a token scan silently
misses spellings it does not recognise (a disambiguator longer than
eleven base-62 digits, a ``u``-prefixed crate name, a backref needing
three digits, a vendor suffix in a packet).  So a name that claims the
v0 form (an optional ``.text.``/``.rodata.`` section prefix, then
``_R``) is read by one validated grammar reader: it rewrites only the
crate disambiguators and backrefs the grammar actually places, refuses
anything it cannot parse completely, and drops a trailing vendor
suffix (``.llvm.<hash>`` and friends), which is not part of the
symbol's identity.  Names that do not claim the v0 form (``sdallocx``,
``_Unwind_Resume``) are returned unchanged.
"""
import re

_DIGITS = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
_BASIC_TYPES = frozenset("abcdefghijlmnopqstuvwxyz")  # basic types, incl. p
_VENDOR_SUFFIX = re.compile(r"\.[A-Za-z0-9._$-]+\Z")
_QUOTED = re.compile(rb'"(?:\.(?:rodata|text)\.)?_R[^"\\\n]*"')


class _Reader:
    """Recursive-descent reader for one v0 path (the part after ``_R``).

    Verbatim input is copied to the output; the only rewrites are the
    crate disambiguator and backref respellings described above.
    ``positions`` maps each rewritten token's input offset, and every
    grammar node's input offset, to its output offset, so a backref can
    be respelled with where its target lands in the portable form.
    """

    def __init__(self, text):
        self.text = text
        self.pos = 0
        self.out = []
        self.out_len = 0
        self.positions = {}
        self.nodes = set()

    def fail(self, what):
        # A non-str reason was interpolated unchecked, so the failure
        # record itself was malformed.
        if type(what) is not str:
            raise ValueError('fail requires exact str message')
        raise ValueError(f"invalid v0 probe symbol: {what} at {self.pos}")

    def peek(self):
        return self.text[self.pos] if self.pos < len(self.text) else ""

    def emit(self, chunk):
        self.out.append(chunk)
        self.out_len += len(chunk)

    def copy(self, end):
        """Copy text[self.pos:end] verbatim and advance to end."""
        self.emit(self.text[self.pos:end])
        self.pos = end

    def node(self):
        self.nodes.add(self.pos)
        self.positions[self.pos] = self.out_len

    # -- numbers -----------------------------------------------------
    def base62(self):
        """Read a base-62 number: [0-9a-zA-Z]* '_' (empty means zero)."""
        start = self.pos
        while self.peek() and self.peek() in _DIGITS:
            self.pos += 1
        digits = self.text[start:self.pos]
        if self.peek() != "_":
            self.fail("unterminated base-62 number")
        if len(digits) > 1 and digits[0] == "0":
            self.fail("non-canonical base-62 number")
        self.pos += 1
        value = 0
        for char in digits:
            value = value * 62 + _DIGITS.index(char)
        return value + bool(digits), start

    def decimal(self):
        start = self.pos
        while self.peek().isdigit() and self.peek() in "0123456789":
            self.pos += 1
        if self.pos == start:
            self.fail("expected a decimal number")
        text = self.text[start:self.pos]
        if len(text) > 1 and text[0] == "0":
            self.fail("non-canonical decimal number")
        return int(text)

    # -- identifiers -------------------------------------------------
    def disambiguator(self):
        """Copy an optional 's' <base-62> disambiguator; report presence."""
        if self.peek() != "s":
            return False
        start = self.pos
        self.pos += 1
        self.base62()
        self.pos = start
        self.copy(self._after_base62(start + 1))
        return True

    def _after_base62(self, pos):
        while pos < len(self.text) and self.text[pos] in _DIGITS:
            pos += 1
        return pos + 1  # the terminating '_', already validated

    def identifier(self, crate=False):
        """Read [<disambiguator>] <undisambiguated-identifier>.

        For a crate root the disambiguator is the Cargo hash being
        erased, so it is replaced by '#'; ``C#`` (this module's own
        portable spelling, which raw v0 cannot contain) is accepted
        as already portable.  Other disambiguators are kept.
        """
        self.node()
        if crate and self.text[self.pos:self.pos + 1] == "#":
            self.copy(self.pos + 1)
        elif crate and self.peek() == "s":
            self.pos += 1
            self.base62()  # validate, then erase
            self.emit("#")
        else:
            self.disambiguator()
        self.undisambiguated()

    def undisambiguated(self):
        self.node()
        start = self.pos
        kind = self.peek()
        if kind in ("u", "p"):
            self.pos += 1
        else:
            kind = ""
        length = self.decimal()
        separator = self.peek() == "_"
        if separator:
            self.pos += 1
        # The name itself: `length` bytes, UTF-8 for the 'u' form.
        name_start = self.pos
        if kind == "u":
            size = 0
            while size < length:
                if self.pos >= len(self.text):
                    self.fail("truncated identifier")
                size += len(self.text[self.pos].encode("utf-8"))
                self.pos += 1
            if size != length:
                self.fail("identifier length splits a character")
        else:
            self.pos += length
            if self.pos > len(self.text):
                self.fail("truncated identifier")
            name = self.text[name_start:self.pos]
            if any(not 0x21 <= ord(char) <= 0x7E or char in '"#\\'
                   for char in name):
                self.fail("non-ASCII identifier without a 'u' prefix")
        if separator and kind != "u":
            first = self.text[name_start:name_start + 1]
            if not (first.isdigit() or first == "_"):
                self.fail("identifier separator before a letter")
        end = self.pos
        self.pos = start
        self.copy(end)

    # -- paths, types, consts ---------------------------------------
    def backref(self):
        start = self.pos
        self.pos += 1  # 'B'
        target, _ = self.base62()
        if target >= start or target not in self.nodes:
            self.fail("back-reference to a non-node offset")
        self.positions[start] = self.out_len
        self.emit(f"B{self.positions[target]}_")

    def path(self):
        self.node()
        kind = self.peek()
        if kind == "C":
            self.copy(self.pos + 1)
            self.identifier(crate=True)
        elif kind == "M":
            self.copy(self.pos + 1)
            self.impl_path()
            self.type()
        elif kind == "X":
            self.copy(self.pos + 1)
            self.impl_path()
            self.type()
            self.path()
        elif kind == "Y":
            self.copy(self.pos + 1)
            self.type()
            self.path()
        elif kind == "N":
            self.copy(self.pos + 1)
            namespace = self.peek()
            if not (namespace.isascii() and namespace.isalpha()):
                self.fail("expected a namespace")
            self.copy(self.pos + 1)
            self.path()
            self.identifier()
        elif kind == "I":
            self.copy(self.pos + 1)
            self.path()
            while self.peek() != "E":
                if not self.peek():
                    self.fail("unterminated generic arguments")
                self.generic_arg()
            self.copy(self.pos + 1)
        elif kind == "B":
            self.backref()
        else:
            self.fail("expected a path")

    def impl_path(self):
        self.disambiguator()
        self.path()

    def lifetime(self):
        self.node()
        start = self.pos
        self.pos += 1  # 'L'
        self.base62()
        self.pos = start
        self.copy(self._after_base62(start + 1))

    def binder(self):
        if self.peek() == "G":
            start = self.pos
            self.pos += 1
            self.base62()
            self.pos = start
            self.copy(self._after_base62(start + 1))

    def generic_arg(self):
        self.node()
        kind = self.peek()
        if kind == "L":
            self.lifetime()
        elif kind == "K":
            self.copy(self.pos + 1)
            self.const()
        else:
            self.type()

    def type(self):
        self.node()
        kind = self.peek()
        if kind in _BASIC_TYPES:
            self.copy(self.pos + 1)
        elif kind in ("R", "Q"):
            self.copy(self.pos + 1)
            if self.peek() == "L":
                self.lifetime()
            self.type()
        elif kind in ("P", "O"):  # *const T / *mut T
            self.copy(self.pos + 1)
            self.type()
        elif kind == "F":
            self.copy(self.pos + 1)
            self.binder()
            if self.peek() == "U":
                self.copy(self.pos + 1)
            if self.peek() == "K":
                self.copy(self.pos + 1)
                if self.peek() == "C":
                    self.copy(self.pos + 1)
                else:
                    self.undisambiguated()
            while self.peek() != "E":
                if not self.peek():
                    self.fail("unterminated function type")
                self.type()
            self.copy(self.pos + 1)
            self.type()
        elif kind == "D":
            self.copy(self.pos + 1)
            self.binder()
            while self.peek() != "E":
                if not self.peek():
                    self.fail("unterminated dyn bounds")
                self.path()
                while self.peek() == "p":
                    self.copy(self.pos + 1)
                    self.identifier()
                    self.generic_arg()
            self.copy(self.pos + 1)
            if self.peek() != "L":
                self.fail("dyn type without a lifetime")
            self.lifetime()
        elif kind == "A":
            self.copy(self.pos + 1)
            self.type()
            self.const()
        elif kind == "S":
            self.copy(self.pos + 1)
            self.type()
        elif kind == "T":
            self.copy(self.pos + 1)
            while self.peek() != "E":
                if not self.peek():
                    self.fail("unterminated tuple type")
                self.type()
            self.copy(self.pos + 1)
        elif kind in "CMXYNIB":
            self.path()
        else:
            self.fail("expected a type")

    def const(self):
        self.node()
        kind = self.peek()
        if kind == "p":
            self.copy(self.pos + 1)
            return
        if kind == "B":
            self.backref()
            return
        type_start = self.pos
        self.type()
        basic = self.text[type_start] if self.pos == type_start + 1 else ""
        start = self.pos
        negative = self.peek() == "n"
        if negative:
            self.pos += 1
        digits = self.pos
        while self.peek() and self.peek() in "0123456789abcdef":
            self.pos += 1
        if self.pos == digits or self.peek() != "_":
            self.fail("expected constant data")
        # The data is a value of the named basic type: 0x100 is not a
        # u8, a negated magnitude is not an unsigned/bool/char, and a
        # bool or char carries only its own values.
        widths = {"a": (8, True), "s": (16, True), "l": (32, True),
                  "x": (64, True), "n": (128, True), "i": (64, True),
                  "h": (8, False), "t": (16, False), "m": (32, False),
                  "y": (64, False), "o": (128, False), "j": (64, False)}
        if basic in widths or basic in "bc":
            value = int(self.text[digits:self.pos], 16)
            if basic == "b":
                valid = not negative and value <= 1
            elif basic == "c":
                valid = (not negative and value <= 0x10FFFF
                         and not 0xD800 <= value <= 0xDFFF)
            else:
                bits, signed = widths[basic]
                if negative:
                    valid = signed and value <= 1 << (bits - 1)
                elif signed:
                    valid = value < 1 << (bits - 1)
                else:
                    valid = value < 1 << bits
            if not valid:
                self.fail("constant data outside its basic type")
        self.pos += 1
        end = self.pos
        self.pos = start
        self.copy(end)


def portable_name(name):
    if type(name) is not str:
        raise TypeError("probe symbol name must be a str")
    prefix = ""
    rest = name
    for section in (".text.", ".rodata."):
        if rest.startswith(section):
            prefix, rest = section, rest[len(section):]
            break
    if not rest.startswith("_R"):
        return name
    reader = _Reader(rest[2:])
    if reader.peek().isdigit():
        start = reader.pos
        reader.decimal()
        end = reader.pos
        reader.pos = start
        reader.copy(end)
    reader.path()
    if reader.peek() and reader.peek() in "CMXYNIB":  # instantiating crate
        reader.path()
    tail = reader.text[reader.pos:]
    if tail and _VENDOR_SUFFIX.match(tail) is None:
        reader.fail("trailing bytes after the v0 path")
    return prefix + "_R" + "".join(reader.out)


def portable_packet(raw):
    # Only rewrite complete quoted v0 names, including control map keys.
    # A quoted string that claims the v0 form but does not parse is data,
    # not a symbol: leaving it byte for byte cannot make two different
    # packets compare equal, so it is kept rather than crashing the
    # comparison.  Vendor-suffixed and '$'-bearing names do parse and
    # are rewritten like any other.
    if type(raw) is not bytes:
        raise TypeError("probe packet must be bytes")

    def rewrite(match):
        try:
            return b'"' + portable_name(match[0][1:-1].decode()).encode() + b'"'
        except (ValueError, UnicodeDecodeError):
            return match[0]

    return _QUOTED.sub(rewrite, raw)
