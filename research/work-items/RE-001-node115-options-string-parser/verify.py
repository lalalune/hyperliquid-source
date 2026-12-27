#!/usr/bin/env python3
"""RE-001: interpret node #115's options-string parser 0x60c1190 and compare the six Python models of it.

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured node is never executed. tools/x86_115.py interprets 0x60c1190, 0x61d11f0, 0x60b97f0, 0x60b79e0 and 0x60b7ac0 from
their ELF bytes. The libstdc++ and libc imports, the map's operator[] 0x60c0e90 and the Status constructor 0x61cf670 are hooks.

    python3 research/work-items/RE-001-node115-options-string-parser/verify.py           # re-derive and compare
    python3 research/work-items/RE-001-node115-options-string-parser/verify.py --write   # regenerate verification.json
"""
import argparse
import hashlib
import importlib
import itertools
import json
import random
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import options_string_parser_115 as model  # noqa: E402
import x86_115 as x  # noqa: E402

PARSER, TRIM, TOKEN, MOVE_STRING, MOVE_STATUS = 0x60C1190, 0x61D11F0, 0x60B97F0, 0x60B79E0, 0x60B7AC0
INDEX, STATUS = 0x60C0E90, 0x61CF670
REAL = (PARSER, TRIM, TOKEN, MOVE_STRING, MOVE_STATUS)
OUT, SOURCE, MAP = x.HEAP_BASE + 0x100, x.HEAP_BASE + 0x200, x.HEAP_BASE + 0x300
ARENA, CANARY = x.HEAP_BASE + 0x1000, 0x5AFE5AFE5AFE5A00
ALPHABET = " \ta=;{}"
COPIES = ("registry_find_115", "registry_find_sibling_115", "find_family_hosts_115", "find_family_merge_115")
# jb -> jbe after the front scan's bound check: the scan may then pass the last character, as a trim that empties whitespace would.
CONTROL = {0x61D1245: (0x72, 0x76)}
EXAMPLES = ("a=1; =2", "a=1;\t=2", "{a=1; =2}", "a=1;=2", "  ", "", "a= ", "a= ;b=2", "a={ };b=2", "a={x;y};b=2", "a={x}y;b=2", "a={x",
            "{a=1}{b=2}", "a=1; \t=2;b=3", "a=1;a=2", "a;b=1", "a")


class Rig(x.Machine):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.memory.statics[0x28] = CANARY
        self.calls = {
            0x63F1770: self.isspace, 0x63F0A60: self.memcpy, 0x63F0E10: self.create, 0x63F0D80: self.free, 0x63F0DC0: self.free,
            0x63F0DB0: self.dispose, 0x63F1780: self.find_first_of, 0x63F0F60: self.find, 0x63F0F00: self.assign,
            0x63F0D90: self.replace, INDEX: self.index, STATUS: self.status}
        self.real = frozenset(REAL)

    def load(self):
        """Decode the five bodies once. fs:0x28 is the stack canary: its prefix is dropped and address 0x28 is served as a constant."""
        for entry in REAL:
            at, end = self.image.exact_fde(entry)
            while at < end:
                if self.read_code(at, 1)[0] == 0x64:
                    row = x.decode(lambda va, count: self.read_code(va + 1, count), at)
                    row.size, row.next = row.size + 1, row.next + 1
                    self.cache[at] = row
                    at = row.next
                else:
                    at = x.decode(self.read_code, at).next
        return self

    def take(self, size):
        at = self.top
        self.top += size + 15 & ~15
        return at

    def text(self, at):
        return self.memory.bytes_at(self.memory.read(at, 8), self.memory.read(at + 8, 8)).decode("latin-1")

    def place(self, at, text):
        """A std::string: short text lives in the object, longer text on the heap."""
        data = text.encode("latin-1")
        body = at + 16 if len(data) < 16 else self.take(len(data) + 1)
        self.memory.put_bytes(body, data + b"\0")
        self.memory.write(at, 8, body)
        self.memory.write(at + 8, 8, len(data))
        if len(data) >= 16:
            self.memory.write(at + 16, 8, len(data))

    # Imports. Each follows the documented behaviour of the named libc or libstdc++ function.
    def isspace(self, m):
        self.regs[x.RAX] = int(self.regs[x.RDI] & 0xFFFFFFFF in (9, 10, 11, 12, 13, 32))

    def memcpy(self, m):
        self.memory.copy(self.regs[x.RDI], self.regs[x.RSI], self.regs[x.RDX])
        self.regs[x.RAX] = self.regs[x.RDI]

    def create(self, m):
        self.regs[x.RAX] = self.take(self.memory.read(self.regs[x.RSI], 8) + 1)

    def free(self, m):
        pass

    def dispose(self, m):
        pass

    def find_first_of(self, m):
        chars = self.memory.bytes_at(self.regs[x.RSI], self.regs[x.RCX]).decode()
        text, start = self.text(self.regs[x.RDI]), self.regs[x.RDX]
        self.regs[x.RAX] = next((i for i in range(start, len(text)) if text[i] in chars), x.MASK[8])

    def find(self, m):
        self.regs[x.RAX] = self.text(self.regs[x.RDI]).find(chr(self.regs[x.RSI] & 0xFF), self.regs[x.RDX]) & x.MASK[8]

    def assign(self, m):
        self.place(self.regs[x.RDI], self.text(self.regs[x.RSI]))

    def replace(self, m):
        at, start, count, data, size = (self.regs[r] for r in (x.RDI, x.RSI, x.RDX, x.RCX, x.R8))
        old = self.text(at)
        self.place(at, old[:start] + self.memory.bytes_at(data, size).decode("latin-1") + old[start + count:])

    def index(self, m):
        assert self.regs[x.RDI] == MAP
        key = self.text(self.regs[x.RSI])
        if key not in self.entries:
            self.entries[key] = self.take(32)
            self.place(self.entries[key], "")
        self.regs[x.RAX] = self.entries[key]

    def status(self, m):
        out, message = self.regs[x.RDI], self.regs[x.RCX]
        assert self.regs[x.RDX] & 0xFFFFFFFF == 0 and self.memory.read(self.regs[x.R8] + 8, 8) == 0
        self.message = self.text(message)
        self.memory.put_bytes(out, bytes([self.regs[x.RSI] & 0xFF]) + bytes(5))
        self.memory.write(out + 8, 8, self.take(8))

    def begin(self, text):
        self.memory.reset(0x8000)
        self.top, self.entries, self.message = ARENA, {}, ""
        self.place(SOURCE, text)

    def trim(self, text):
        self.begin(text)
        self.run(TRIM, {x.RDI: OUT, x.RSI: SOURCE})
        return self.text(OUT)

    def parse(self, text):
        self.begin(text)
        assert self.run(PARSER, {x.RDI: OUT, x.RSI: SOURCE, x.RDX: MAP}) == OUT
        assert self.top < x.HEAP_BASE + 0x8000
        return self.memory.read(OUT, 1), self.message, {key: self.text(at) for key, at in self.entries.items()}


def inputs():
    rows = list(EXAMPLES)
    for size in range(5):
        rows += map("".join, itertools.product(ALPHABET, repeat=size))
    rng = random.Random(115)
    for _ in range(3000):
        rows.append("".join(rng.choices(ALPHABET + "bc\n\v\f\r\x1c\xa0", (6, 2, 6, 8, 5, 3, 3, 2, 2, 1, 1, 1, 1, 1, 1), k=rng.randrange(5, 40))))
    pieces = ("a", "key_longer_than_fifteen", "=", "=", ";", "; ", " ", "\t", "{", "}", "{x=1;y=2}", "v", "a value of more than 15")
    for _ in range(3000):
        rows.append("".join(rng.choices(pieces, k=rng.randrange(2, 14))))
    return list(dict.fromkeys(rows))


def wrapper(text):
    status, entries = importlib.import_module("parse_then_apply_wrapper_115").parse_kv_text(text)
    return status.code, status.message, entries


def host(text):
    code, entries, message = importlib.import_module("options_map_host_e510_115").parse_kv_text(text)
    return code, message, entries


def copy_of(name):
    module = importlib.import_module(name)

    def run(text):
        table = module.OptionsMap()
        status = module.parse_options(text, table)
        keys = {text[a:b] for a in range(len(text)) for b in range(a + 1, len(text) + 1)} if len(text) < 48 else None
        found = {key: table.find(key) for key in keys if table.find(key) is not None} if keys is not None else None
        return status.code, (status.msg or "").removeprefix(": "), found
    return run


def compare(target):
    """Count the disagreements of each model. Two models report no entries after an error, where the target leaves the earlier ones."""
    wrong = dict.fromkeys(("options_string_parser_115", "parse_then_apply_wrapper_115", "options_map_host_e510_115", *COPIES), 0)
    copies = {name: copy_of(name) for name in COPIES}
    for text, (code, message, entries) in target.items():
        wrong["options_string_parser_115"] += model.parse(text) != (code, message, entries)
        kept = {} if code else entries
        wrong["parse_then_apply_wrapper_115"] += wrapper(text) != (code, message, kept)
        wrong["options_map_host_e510_115"] += host(text) != (code, message, kept)
        if len(text) < 24:  # the hash-map copies are slow to read back
            for name, run in copies.items():
                wrong[name] += run(text) != (code, message, entries)
    return wrong


def derive():
    image = x.load_image()
    rig, texts = Rig(image).load(), inputs()
    target = {text: rig.parse(text) for text in texts}
    trims = {text: rig.trim(text) for text in texts}
    for at, (old, _) in CONTROL.items():
        assert image.blob[image.offset(at)] == old
    patched = Rig(image, {at: new for at, (_, new) in CONTROL.items()}).load()
    emptied = {text: patched.trim(text) for text in texts}
    blank = [text for text in texts if text and not text.strip(model.SPACE)]
    outcomes = {}
    for code, message, _ in target.values():
        outcomes[message or "ok"] = outcomes.get(message or "ok", 0) + 1
    digest = hashlib.sha256(json.dumps([[t, *target[t], trims[t]] for t in texts]).encode()).hexdigest()
    code = {hex(at): hashlib.sha256(image.blob[image.offset(at):image.offset(at) + image.exact_fde(at)[1] - at]).hexdigest() for at in REAL}
    return {
        "target_sha256": x.SHA256, "bodies_sha256": code, "inputs": len(texts), "outcomes": dict(sorted(outcomes.items())),
        "rows_sha256": digest, "model_disagreements": compare(target),
        "trim": {"disagreements": sum(model.trim(t) != trims[t] for t in texts), "whitespace_only_inputs": len(blank),
                 "whitespace_only_kept_last_character": sum(trims[t] == t[-1] for t in blank)},
        "controls": {
            "patched_0x61d1245_whitespace_only_trimmed_to_empty": sum(emptied[t] == "" for t in blank),
            "patched_0x61d1245_other_inputs_changed": sum(emptied[t] != trims[t] for t in texts if t not in set(blank)),
            "refuse_whitespace_key_rule_disagreements": sum(refusing(t) != target[t] for t in texts)},
        "examples": [{"input": t, "code": target[t][0], "message": target[t][1], "entries": target[t][2]} for t in EXAMPLES]}


def refusing(text):
    """The rule of #11230 and df94708a4f: the same parser with a trim that empties whitespace."""
    real, model.trim = model.trim, lambda value: value.strip(model.SPACE)
    try:
        return model.parse(text)
    finally:
        model.trim = real


EXPECTED_OFFLINE_LOG_EXACT = ['{', ' "target_sha256": "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301",', ' "bodies_sha256": {', '  "0x60c1190": "78040711c766d8aea15f55d5075769becbd4bff0aa59dbae88029f4706272f82",', '  "0x61d11f0": "c4e9b935c62814d2b28b7bb260fcef784b40c809adf780bb31f02920a1b44916",', '  "0x60b97f0": "0a9e5a2fd8d638492f3ab1c90b709856b59b0c77dc7e8ef125a37536da9f2b4f",', '  "0x60b79e0": "5e096d9387e2b6effd739dfeaa2c74bde00c44d9f11561eab16d2ebda4f4c200",', '  "0x60b7ac0": "a8954885be1f695a9f9b3e47b8bd4045ef499e9d996018c98416b60ee990757a"', ' },', ' "inputs": 8474,', ' "outcomes": {', '  "Empty key found": 1880,', '  "Mismatched curly braces for nested options": 52,', '  "Mismatched key value pair, \'=\' expected": 249,', '  "Unexpected char in key": 5836,', '  "Unexpected chars after nested options": 39,', '  "ok": 418', ' },', ' "rows_sha256": "dae90d67378b03dd9b49643517a9c04b58d9b3f685c4bda01e7908fd48d14215",', ' "model_disagreements": {', '  "options_string_parser_115": 0,', '  "parse_then_apply_wrapper_115": 0,', '  "options_map_host_e510_115": 0,', '  "registry_find_115": 0,', '  "registry_find_sibling_115": 0,', '  "find_family_hosts_115": 0,', '  "find_family_merge_115": 0', ' },', ' "trim": {', '  "disagreements": 0,', '  "whitespace_only_inputs": 30,', '  "whitespace_only_kept_last_character": 30', ' },', ' "controls": {', '  "patched_0x61d1245_whitespace_only_trimmed_to_empty": 30,', '  "patched_0x61d1245_other_inputs_changed": 0,', '  "refuse_whitespace_key_rule_disagreements": 87', ' }', '}']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    result = derive()
    path = PACKET / "verification.json"
    if parser.parse_args().write:
        path.write_text(json.dumps(result, indent=1) + "\n")
    elif json.loads(path.read_text()) != result:
        raise SystemExit("verification.json differs from the re-derived result")
    print(json.dumps({key: value for key, value in result.items() if key != "examples"}, indent=1))
    if any(result["model_disagreements"].values()) or result["trim"]["disagreements"]:
        raise SystemExit("a model disagrees with the target")


if __name__ == "__main__":
    main()
