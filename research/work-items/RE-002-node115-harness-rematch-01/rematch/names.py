"""Names, owners and callee comparison for compiled symbols."""
import re

THIRD = None
STD = {"core": "rust-core", "alloc": "rust-alloc", "std": "rust-std", "std_detect": "rust-std", "panic_unwind": "rust-std", "compiler_builtins": "compiler-builtins"}
# Crates of the harnesses that hold stand-ins for first-party types, with the component of those types.
FIRST = {"alt_state_decode": "foundation", "alt_trading_json_decode": "foundation", "json_struct_readers": "foundation",
         "global_constants": "constants", "node115_base": "foundation"}
ESC = (("$LT$", "<"), ("$GT$", ">"), ("$u20$", " "), ("$RF$", "&"), ("$LP$", "("), ("$RP$", ")"), ("$C$", ", "), ("$u5b$", "["), ("$BP$", "*"),
       ("$u5d$", "]"), ("$u7b$", "{"), ("$u7d$", "}"), ("$u3b$", ";"), ("$u27$", "'"), ("$u2b$", "+"), ("$u22$", '"'), ("$u3d$", "="), ("..", "::"))


def plain(symbol):
    """Readable path of a legacy mangled symbol without its hash; other symbols unchanged without suffix."""
    symbol = re.sub(r"\.llvm\.\d+$", "", symbol)
    if not symbol.startswith("_ZN"):
        return symbol
    parts, rest = [], symbol[3:]
    while rest[:1].isdigit():
        n = re.match(r"\d+", rest)[0]
        parts.append(rest[len(n):len(n) + int(n)]); rest = rest[len(n) + int(n):]
    if parts and re.fullmatch(r"h[0-9a-f]{16}", parts[-1]):
        parts.pop()
    text = "::".join(parts)
    for a, b in ESC:
        text = text.replace(a, b)
    return re.sub(r"(^|::)_<", r"\1<", text)


def v0_crate(symbol):
    """Crate roots named in a v0 symbol, in order."""
    out = []
    for m in re.finditer(r"C(?:s[0-9A-Za-z]*_)?(\d+)", symbol):
        n = int(m[1])
        if 0 < n < 64 and m.end() + n <= len(symbol):
            w = symbol[m.end():m.end() + n].lstrip("_") if symbol[m.end()] == "_" else symbol[m.end():m.end() + n]
            out.append(w)
    return out


def crate(symbol):
    """Crate that defines the function. An impl for a type parameter or a core type belongs to the crate of the trait."""
    if not symbol.startswith("_ZN"):
        c = v0_crate(symbol)
        return c[0] if c else None
    name = plain(symbol)
    if name.startswith("core::ptr::drop_in_place"):
        return "core"
    if not name.startswith("<"):
        return re.match(r"\w+", name)[0]
    head, _, trait = name[1:].partition(" as ")
    head = re.sub(r"^(<|&|mut |\*const |\*mut |\[|\()+", "", head)
    m = re.match(r"(\w+)::", head)
    t = re.match(r"(\w+)::", trait)
    if m and (m[1] not in STD or not t or t[1] in STD):
        return m[1]
    return t[1] if t else None


def key(text):
    """Function identity without type arguments: the last two path words, e.g. ('str', 'write_str')."""
    if re.search(r"_ZN\d", text):
        text = plain(re.search(r"_ZN[\w$.]+", text)[0])
    if text.startswith("_R"):
        words = re.findall(r"\d+([a-z_][a-z0-9_]+)", text)
        return tuple(words[-1:])
    text = re.sub(r"::h[0-9a-f]{8,16}\b.*$", "", text)
    if "drop_in_place" in text:
        return ("drop_in_place",)
    depth, out = 0, ""
    for c in text.split(" (0x")[0]:
        if c == "<":
            depth += 1
        elif c == ">":
            depth -= 1
        elif not depth:
            out += c
    words = re.findall(r"\w+", out.split(" ")[-1] if "::" in out else out)
    return tuple(w for w in words if not w.startswith("impl"))[-1:]
