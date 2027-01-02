#!/usr/bin/env python3
"""Static Linux #115 replay. Run from the repository root."""
import argparse
import csv
import json
from pathlib import Path

import account
import channels
import producer
import paths
from witness import (
    ACCOUNT, BUILD, COMMIT, ENCODE, HERE, INSTALL, JOURNAL, LEGACY, OLD, STORE, TARGET, UPDATE,
    incoming, read_binary, require, sha,
)


def inputs():
    for line in (HERE / "INPUTS.sha256").read_text().splitlines():
        digest, path = line.split("  ", 1)
        require(sha(Path(path).read_bytes()) == digest, "input " + path)


def controls(b):
    """Each mutation is local to an already decoded instruction or an in-memory pointer."""
    rows = []
    for name, a, off, pos, bit, fn in (
        ("account empty-code length", ACCOUNT, 0x47, 3, 0x10, account.account),
        ("empty hash comparison", ACCOUNT, 0x7c, 0, 1, account.account),
        ("pinned presence inverted", ACCOUNT, 0x1d5, 0, 1, account.account),
        ("account Arc spill", ACCOUNT, 0x20a, 4, 8, account.account),
        ("empty account branch", ACCOUNT, 0x2b0, 0, 1, account.normalized),
        ("account erase", ACCOUNT, 0x2db, 1, 1, account.normalized),
        ("prefix length", ACCOUNT, 0x301, 1, 1, account.normalized),
        ("prefix erase", ACCOUNT, 0x309, 1, 1, account.normalized),
        ("slot bypass", COMMIT, 0x257, 1, 1, account.commits),
        ("installer length", INSTALL, 0x1c7, 0, 1, producer.installer),
        ("installer conjunction", INSTALL, 0x256, 0, 1, producer.installer),
        ("installer Bytes length", INSTALL, 0x270, 3, 8, producer.installer),
        ("installer updater", INSTALL, 0x2d8, 1, 1, producer.installer),
        ("WHYPE address branch", INSTALL, 0x3bf, 1, 1, producer.wrapped),
        ("WHYPE decimals", INSTALL, 0x52a, 5, 1, producer.wrapped),
        ("Once adjacent method", 0x5c87d50, 0xf4, 2, 0x38, producer.keys),
        ("hash padded code", 0x434fe30, 0x2f, 3, 0x10, producer.keys),
        ("builder prefix spill", BUILD, 0x9a, 4, 8, producer.builder),
        ("builder table field", BUILD, 0xf7, 3, 8, producer.builder),
        ("push width threshold", LEGACY, 0xb4, 1, 1, producer.analysis),
        ("omit stop padding", LEGACY, 0x13d, 3, 1, producer.analysis),
        ("allocation parity", LEGACY, 0x2f5, 0, 1, producer.analysis),
        ("read discriminant", UPDATE, 0x46, 3, 1, channels.updater),
        ("equal byte branch", UPDATE, 0xa0, 1, 1, channels.updater),
        ("replacement reference", UPDATE, 0x270, 4, 8, channels.updater),
        ("row value offset", STORE, 0x2a, 3, 8, channels.routes),
        ("journal value offset", STORE, 0x33b, 4, 8, channels.routes),
        ("ordinary serializer mode", STORE, 0x3bb, 9, 1, channels.routes),
        ("named serializer mode", STORE, 0x4da, 9, 1, channels.routes),
        ("journal outer argument", JOURNAL, 0xb2, 4, 8, channels.encoders),
        ("human-readable flag", ENCODE, 0x76, 3, 1, channels.encoders),
        ("bin8 discriminator", 0x41c5d30, 0x3f, 3, 1, channels.framing),
    ):
        code = b.decode(a)
        i = next(j for j, ins in enumerate(code) if ins.address == a + off)
        old = code[i]
        data = bytearray(old.bytes)
        data[pos] ^= bit
        changed = list(b.decoder.disasm(bytes(data), a + off))
        require(len(changed) == 1 and changed[0].size == old.size, name + " malformed control")
        try:
            code[i] = changed[0]
            fn(b)
        except ValueError as e:
            rows.append([name, hex(a + off), str(e)])
        else:
            raise ValueError("accepted mutation " + name)
        finally:
            code[i] = old
    for name, slot, other, fn in (
        ("neighboring static table", 0x64fd918, 0x6403fc0, producer.descriptors),
        ("other system payload", 0x64fd8f8 + 8, 0x7a0b31, producer.descriptors),
        ("Once adjacent target", 0x6487608, 0x4354060, producer.keys),
        ("other account target", 0x64e9530, COMMIT, account.commits),
    ):
        old = b.rela[slot]
        require(old != (8, other), "unchanged control")
        try:
            b.rela[slot] = (8, other)
            fn(b)
        except ValueError as e:
            rows.append([name, hex(slot), str(e)])
        else:
            raise ValueError("accepted pointer " + name)
        finally:
            b.rela[slot] = old
    return rows


def examples():
    # Synthetic boundary cases exercise the signed PUSH comparison, terminal STOP and carry.
    cases = (("00", 0), ("5b", 1), ("60", 2), ("6000", 1), ("600000", 0),
             ("7f", 33), ("80", 1), ("e600", 1), ("e7", 2), ("e800", 1), ("e900", 0))
    for text, extra in cases:
        require(producer.padding(bytes.fromhex(text))[2] == extra, "padding " + text)
    return dict(cases)


def header(n):
    require(0 <= n < 1 << 32, "u32 logical length")
    size = 1 if n < 256 else 2 if n < 65536 else 4
    return (bytes([{1: 0xc4, 2: 0xc5, 4: 0xc6}[size]]) + n.to_bytes(size, "big")).hex()


def verify(b):
    with (OLD / "bounds.tsv").open() as file:
        prior = {r["pc"]: r for r in csv.DictReader(file, delimiter="\t") if r["kind"] == "open"}
    report = dict(target_sha256=TARGET, direct=incoming(b), commits=account.commits(b),
                  account=account.account(b), normalized=account.normalized(b), presence=account.presence(b),
                  descriptors=producer.descriptors(b), hashes=producer.keys(b), installer=producer.installer(b),
                  wrapped=producer.wrapped(b), analysis=producer.analysis(b), builder=producer.builder(b),
                  reader=channels.reader(b), updater=channels.updater(b), routes=channels.routes(b),
                  encoders=channels.encoders(b), framing=channels.framing(b), padding=examples(), cases=paths.traced(b))
    for record in report["descriptors"]:
        n = record["prefix"]
        record.update(bin_header=header(n), json_string_length=2 * n + 2, element_bytes=32 + n)
    require([r["bin_header"] for r in report["descriptors"]] == ["c50220", "c47a", "c507f9"], "headers")
    require([header(n) for n in (0, 255, 256, 65535, 65536)] ==
            ["c400", "c4ff", "c50100", "c5ffff", "c600010000"], "header boundaries")
    targets = report["encoders"]["installer_targets"]
    require(prior.keys() == targets.keys() and len(prior) == 6, "six prior sites")
    rows = [["pc", "method", "installer_if_reached", "account_owner", "global"]]
    for pc, item in prior.items():
        expected = ["0x161c5d0", "0x161c620"] if item["method"] == "bytes_input_clone" else ["0x161bc50"]
        require(targets[pc] == expected and not item["targets"], "conditional destinations")
        rows.append([pc, item["method"], ",".join(targets[pc]), "open", "open"])
    report["fdes"] = {hex(a): dict(end=hex(b.image.fdes[a]["end"]), instructions=len(b.decode(a)),
                      sha256=sha(b.image.body(a, b.image.fdes[a]["end"] - a))) for a in sorted(b.visited)}
    report["controls"] = controls(b)
    return report, rows


def run():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--export", type=Path)
    args = parser.parse_args()
    inputs()
    report, rows = verify(read_binary())
    print("#115 Linux x86-64", TARGET)
    print(len(report["fdes"]), "FDEs decoded.", sum(map(len, report["direct"].values())),
          "direct/slot calls to eight entries.")
    print("3 installer descriptors. 6 conditional sites. 6 global sets remain open.")
    print(len(report["cases"]), "conditional return traces.")
    print(len(report["padding"]), "padding examples. 5 header boundaries.", len(report["controls"]),
          "mutations rejected.")
    files = {"records.json": json.dumps(report, sort_keys=True, indent=2) + "\n",
             "conditional.tsv": "".join("\t".join(r) + "\n" for r in rows)}
    for name, text in files.items():
        data = text.encode()
        if args.export:
            args.export.mkdir(parents=True, exist_ok=True)
            (args.export / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, "replay mismatch " + name)
        print(sha(data), name)


if __name__ == "__main__":
    run()
