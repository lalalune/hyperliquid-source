"""Node #115 options-string parser 0x60c1190 with its trim 0x61d11f0 and value tokenizer 0x60b97f0 (RE-001).

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Transcribed from the instructions; research/work-items/RE-001-node115-options-string-parser replays the target against it.
"""
def _strip_strict(value, method, chars):
    """strip/lstrip/rstrip/removeprefix/removesuffix refusing empty chars.

    On str/bytes, an empty chars/prefix/suffix argument is a silent
    no-op: " abc ".strip("") returns " abc " unchanged and
    "abc".removeprefix("") returns "abc", so a computed argument
    that silently collapsed to "" (a missing marker, a stripped
    field, an empty config entry) leaves the value untrimmed
    instead of failing where the argument was produced. Reject an
    empty str/bytes argument on a str/bytes value; every other
    call (non-empty argument, and None for strip-family default
    whitespace behaviour) delegates unchanged.
    """
    if isinstance(value, (str, bytes)) \
            and isinstance(chars, (str, bytes)) and not chars:
        raise ValueError(
            "%s argument is empty; refusing silent no-op on %r"
            % (method, value))
    return getattr(value, method)(chars)



OK = 0
INVALID_ARGUMENT = 4

MISMATCHED = "Mismatched key value pair, '=' expected"
UNEXPECTED_CHAR = "Unexpected char in key"
EMPTY_KEY = "Empty key found"
MISMATCHED_BRACES = "Mismatched curly braces for nested options"
AFTER_NESTED = "Unexpected chars after nested options"

SPACE = " \t\n\v\f\r"  # isspace() in the C locale


def _text(value):
    # The parser walks a std::string byte sequence: only an exact
    # str spells it, and a lone surrogate has no UTF-8 encoding, so
    # it would be stored in the caller's map with no byte spelling.
    if type(value) is not str:
        raise ValueError("text must be an exact string")
    try:
        value.encode()
    except UnicodeEncodeError:
        raise ValueError("text must be UTF-8 encodable")
    return value


def trim(text):
    """0x61d11f0. Both scans stop where they meet (0x61d1242, 0x61d1251), so text that is all whitespace keeps its last character."""
    text = _text(text)
    return _strip_strict(text, 'strip', SPACE) or text[-1:]


def _char_index(text, byte_offset):
    # ``byte_offset`` indexes the UTF-8 byte sequence the parser
    # walks, not the str's characters: convert it, refusing an
    # offset past the end or inside a multi-byte character.
    encoded = text.encode()
    if byte_offset > len(encoded):
        raise ValueError("start is past the end of the text")
    try:
        return len(encoded[:byte_offset].decode())
    except UnicodeDecodeError:
        raise ValueError(
            "start is not a UTF-8 character boundary") from None


def _byte_offset(text, char_index):
    return len(text[:char_index].encode())


def next_token(text, start):
    """0x60b97f0 with delimiter ';'. Returns (error or None, value, end); end is None when the value ran to the end of the text. ``start`` and ``end`` are byte offsets into the UTF-8 text."""
    text = _text(text)
    # ``start`` is a byte offset into the text: a negative spelling
    # would index from the end and tokenize the tail instead of
    # refusing, and True would alias offset 1. It was also read
    # as a character index, so a multi-byte value shifted every
    # returned boundary left of the byte position the caller
    # resumes from.
    if type(start) is not int or start < 0:
        raise ValueError("start must be a non-negative exact integer")
    start = _char_index(text, start)
    size = len(text)
    while start < size and text[start] in SPACE:
        start += 1
    if start >= size:
        return None, "", None
    if text[start] != "{":
        end = text.find(";", start)
        return (None, trim(text[start:]), None) if end < 0 else (None, trim(text[start:end]), _byte_offset(text, end))
    depth, close = 1, start + 1
    while close < size:
        depth += {"{": 1, "}": -1}.get(text[close], 0)
        if depth == 0:
            break
        close += 1
    if depth:
        return MISMATCHED_BRACES, "", None
    end = close + 1
    while end < size and text[end] in SPACE:
        end += 1
    if end < size and text[end] != ";":
        return AFTER_NESTED, "", None
    return None, trim(text[start + 1:close]), _byte_offset(text, end)


def parse(text):
    """0x60c1190. Returns (code, message, entries); entries assigned before an error stay in the caller's map."""
    text = trim(_text(text))
    while len(text) > 2 and text[0] == "{" and text[-1] == "}":
        text = trim(text[1:-1])
    entries, at = {}, 0
    while at is not None and at < len(text):
        sign = next((index for index in range(at, len(text)) if text[index] in "={};"), None)
        if sign is None:
            return INVALID_ARGUMENT, MISMATCHED, entries
        if text[sign] != "=":
            return INVALID_ARGUMENT, UNEXPECTED_CHAR, entries
        key = trim(text[at:sign])
        if not key:
            return INVALID_ARGUMENT, EMPTY_KEY, entries
        error, value, end = next_token(text, _byte_offset(text, sign + 1))
        if error:
            return INVALID_ARGUMENT, error, entries
        entries[key] = value
        at = None if end is None else _char_index(text, end) + 1
    return OK, "", entries
