"""Node #115 options-string parser 0x60c1190 with its trim 0x61d11f0 and value tokenizer 0x60b97f0 (RE-001).

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Transcribed from the instructions; research/work-items/RE-001-node115-options-string-parser replays the target against it.
"""

OK = 0
INVALID_ARGUMENT = 4

MISMATCHED = "Mismatched key value pair, '=' expected"
UNEXPECTED_CHAR = "Unexpected char in key"
EMPTY_KEY = "Empty key found"
MISMATCHED_BRACES = "Mismatched curly braces for nested options"
AFTER_NESTED = "Unexpected chars after nested options"

SPACE = " \t\n\v\f\r"  # isspace() in the C locale


def _exact_text(text):
    # The native routines read a plain byte string. A str subclass
    # can override strip/find/slicing/len, so the scan would read
    # different bytes than the value holds (a subclass whose strip
    # returns "a=1" parses as that entry whatever its own bytes
    # are); bytes/None must be refused, not crash in strip.
    if type(text) is not str:
        raise TypeError("text must be an exact string")
    return text


def trim(text):
    """0x61d11f0. Both scans stop where they meet (0x61d1242, 0x61d1251), so text that is all whitespace keeps its last character."""
    text = _exact_text(text)
    return text.strip(SPACE) or text[-1:]


def next_token(text, start):
    """0x60b97f0 with delimiter ';'. Returns (error or None, value, end); end is None when the value ran to the end of the text."""
    text = _exact_text(text)
    # start is a byte offset into the string: bool must not alias
    # offset 1, a float spelling must not crash the indexing, and
    # a negative spelling is out of range, not from-the-end.
    if type(start) is not int or start < 0:
        raise TypeError("start must be an exact non-negative integer")
    size = len(text)
    while start < size and text[start] in SPACE:
        start += 1
    if start >= size:
        return None, "", None
    if text[start] != "{":
        end = text.find(";", start)
        return (None, trim(text[start:]), None) if end < 0 else (None, trim(text[start:end]), end)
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
    return None, trim(text[start + 1:close]), end


def parse(text):
    """0x60c1190. Returns (code, message, entries); entries assigned before an error stay in the caller's map."""
    text = trim(_exact_text(text))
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
        error, value, end = next_token(text, sign + 1)
        if error:
            return INVALID_ARGUMENT, error, entries
        entries[key] = value
        at = None if end is None else end + 1
    return OK, "", entries
