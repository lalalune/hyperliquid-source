#!/usr/bin/env python3
"""Verify the const-hex 1.14.0/1.14.1 #115 release-identifiability bound.

Read-only by default. No compiler, network access, or target execution is used.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
from pathlib import Path
import struct
import tarfile
import tomllib

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
LINK_PACKET = ROOT / "research/work-items/RE-002-node115-const-codecs-link"
BASE_REVISION = "4bcc754a839034ddd665f940ac4e2a7910a9d759"
VERSIONS = ("1.14.0", "1.14.1")
ARCHIVE_SHA256 = {
    "1.14.0": "4b0485bab839b018a8f1723fc5391819fea5f8f0f32288ef8a735fd096b6160c",
    "1.14.1": "83e22e0ed40b96a48d3db274f72fd365bd78f67af39b6bbd47e8a15e1c6207ff",
}
VCS_REVISION = {
    "1.14.0": "624ea075fa311ebdfdcf24029e5b70944ad5e29e",
    "1.14.1": "056454ce71e14f36b20f218e5fa2b4a8ce7be459",
}
EXPECTED_DIFFERENCES = {
    ".cargo_vcs_info.json",
    "Cargo.lock",
    "Cargo.toml",
    "Cargo.toml.orig",
    "src/impl_core.rs",
    "src/traits.rs",
}
EXPECTED_LOCATIONS = (
    (0x63F6020, "src/lib.rs", 561, 20),
    (0x63F64E8, "src/lib.rs", 561, 20),
    (0x64075C0, "src/lib.rs", 659, 26),
    (0x64075D8, "src/lib.rs", 677, 12),
    (0x6445908, "src/lib.rs", 561, 20),
    (0x648F528, "src/lib.rs", 561, 20),
    (0x64B1020, "src/lib.rs", 561, 20),
    (0x64BEF50, "src/lib.rs", 561, 20),
)
LICENSE_SHA256 = {
    "LICENSE-MIT": "23f18e03dc49df91622fe2a76176497404e46ced8a715d9d2b67a7446571cca3",
    "LICENSE-APACHE": "62c7a1e35f56406896d7aa7ca52d0cc0d272ac022b5d2796e7d6905db8a3636a",
}


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_archive(version: str) -> dict[str, bytes]:
    path = HERE / "sources" / f"const-hex-{version}.crate"
    raw = path.read_bytes()
    assert sha(raw) == ARCHIVE_SHA256[version], f"archive digest: {version}"
    prefix = f"const-hex-{version}/"
    with tarfile.open(path, "r:gz") as archive:
        members = {
            member.name[len(prefix):]: archive.extractfile(member).read()
            for member in archive.getmembers()
            if member.isfile() and member.name.startswith(prefix)
        }
    assert members, f"empty archive: {version}"
    return members


def elf_sections(data: bytes) -> dict[str, tuple[int, ...]]:
    assert data[:6] == b"\x7fELF\x02\x01", "not little-endian ELF64"
    assert struct.unpack_from("<H", data, 18)[0] == 62, "target is not x86-64"
    shoff = struct.unpack_from("<Q", data, 40)[0]
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 58)
    headers = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shentsize) for i in range(shnum)]
    strings = headers[shstrndx]

    def name(offset: int) -> str:
        start = strings[4] + offset
        return data[start:data.index(0, start)].decode("ascii")

    return {name(header[0]): header for header in headers}


def const_hex_locations(data: bytes) -> list[dict]:
    sections = elf_sections(data)
    rodata, relro, rela = sections[".rodata"], sections[".data.rel.ro"], sections[".rela.dyn"]
    relative = {}
    for position in range(rela[4], rela[4] + rela[5], 24):
        slot, info, addend = struct.unpack_from("<QQq", data, position)
        if info & 0xFFFFFFFF == 8:  # R_X86_64_RELATIVE
            relative[slot] = addend
    rows = []
    for slot, path_va in sorted(relative.items()):
        if not (relro[3] <= slot <= relro[3] + relro[5] - 24):
            continue
        if not (rodata[3] <= path_va < rodata[3] + rodata[5]):
            continue
        record = relro[4] + slot - relro[3]
        length, line, column = struct.unpack_from("<QII", data, record + 8)
        if not (1 <= length <= 500 and 1 <= line <= 500000 and 1 <= column <= 5000):
            continue
        if path_va + length > rodata[3] + rodata[5]:
            continue
        path_offset = rodata[4] + path_va - rodata[3]
        raw_path = data[path_offset:path_offset + length]
        marker = b"/home/ubuntu/hl/code_Mainnet/z_vendor/const-hex/"
        if not raw_path.startswith(marker) or not raw_path.endswith(b".rs"):
            continue
        rows.append({
            "location_va": slot,
            "path_va": path_va,
            "file": raw_path[len(marker):].decode("ascii"),
            "line": line,
            "column": column,
        })
    return rows


def token_starts(line: str, column: int) -> bool:
    def word(char: str) -> bool:
        return char.isalnum() or char == "_"

    char = line[column - 1:column]
    if not char or char.isspace() or char in "}])/;,":
        return False
    return not (column > 1 and word(char) and word(line[column - 2]))


def validate_locations(members: dict[str, dict[str, bytes]], rows: list[dict]) -> list[dict]:
    actual = tuple((row["location_va"], row["file"], row["line"], row["column"]) for row in rows)
    assert actual == EXPECTED_LOCATIONS, "const-hex Location inventory changed"
    result = []
    for row in rows:
        coordinate = {key: row[key] for key in ("location_va", "path_va", "file", "line", "column")}
        coordinate["release_coordinates"] = {}
        for version in VERSIONS:
            lines = members[version][row["file"]].decode("utf-8").split("\n")
            source_line = lines[row["line"] - 1]
            assert token_starts(source_line, row["column"]), (
                f"source coordinate rejected: {version} {row['file']}:{row['line']}:{row['column']}"
            )
            coordinate["release_coordinates"][version] = {
                "token_starts": True,
                "line_sha256": sha(source_line.encode("utf-8")),
            }
        result.append(coordinate)
    return result


def normalized_manifest(members: dict[str, bytes], name: str) -> dict:
    document = tomllib.loads(members[name].decode("utf-8"))
    document["package"]["version"] = "*"
    # Development-only dependencies cannot be inferred from, or affect, a normal
    # library build. The releases differ only by removing dev hex-literal here.
    document.pop("dev-dependencies", None)
    return document


def normalized_impl_core(members: dict[str, bytes], version: str) -> str:
    text = members["src/impl_core.rs"].decode("utf-8")
    if version == "1.14.1":
        new = """    unsafe {
        mem::transmute_copy::<[MaybeUninit<T>; N], MaybeUninit<[T; N]>>(&mem::ManuallyDrop::new(
            &array,
        ))
    }"""
        old = "    mem::transmute_copy::<[MaybeUninit<T>; N], MaybeUninit<[T; N]>>(&mem::ManuallyDrop::new(&array))"
        assert new in text, "unexpected 1.14.1 unsafe-block shape"
        text = text.replace(new, old)
    # The only other implementation difference is doc-link syntax. Keep inner
    # safety comments and all non-doc lines in this comparison.
    return "\n".join(line for line in text.split("\n") if not line.lstrip().startswith("///"))


def normalized_traits(members: dict[str, bytes], version: str) -> str:
    text = members["src/traits.rs"].decode("utf-8")
    if version == "1.14.1":
        new = """#[cfg(feature = "alloc")]
#[allow(unused_imports)]
use alloc::{
    borrow::{Cow, ToOwned},
    boxed::Box,
    rc::Rc,
    string::String,
    vec::Vec,
};

#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
#[allow(unused_imports)]
use alloc::sync::Arc;"""
        old = """#[cfg(feature = "alloc")]
#[allow(unused_imports)]
use alloc::{
    borrow::{Cow, ToOwned},
    boxed::Box,
    rc::Rc,
    string::String,
    sync::Arc,
    vec::Vec,
};"""
        assert new in text, "unexpected 1.14.1 Arc import shape"
        text = text.replace(new, old)
        # x86-64 has pointer-width atomics, so these cfgs select the same impl.
        text = text.replace(
            '#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]',
            '#[cfg(feature = "alloc")]',
        )
    return text


def compare_sources(members: dict[str, dict[str, bytes]]) -> dict:
    first, second = (members[version] for version in VERSIONS)
    assert first.keys() == second.keys(), "archive member set differs"
    differences = {name for name in first if first[name] != second[name]}
    assert differences == EXPECTED_DIFFERENCES, f"unexpected release differences: {sorted(differences)}"
    for name in ("Cargo.toml", "Cargo.toml.orig"):
        assert normalized_manifest(first, name) == normalized_manifest(second, name), name
    for version in VERSIONS:
        vcs = json.loads(members[version][".cargo_vcs_info.json"])
        assert vcs == {"git": {"sha1": VCS_REVISION[version]}, "path_in_vcs": ""}
        assert normalized_manifest(members[version], "Cargo.toml")["package"]["license"] == "MIT OR Apache-2.0"
        for license_name, digest in LICENSE_SHA256.items():
            assert sha(members[version][license_name]) == digest
            assert (HERE / license_name).read_bytes() == members[version][license_name]
    assert normalized_impl_core(first, "1.14.0") == normalized_impl_core(second, "1.14.1")
    assert normalized_traits(first, "1.14.0") == normalized_traits(second, "1.14.1")
    # The archive lockfiles are development locks, not evidence of #115's graph.
    for version, release in zip(VERSIONS, (first, second)):
        lock = tomllib.loads(release["Cargo.lock"].decode("utf-8"))
        package = next(package for package in lock["package"] if package["name"] == "const-hex")
        assert package["version"] == version
    return {
        "archive_member_count": len(first),
        "identical_members": len(first) - len(EXPECTED_DIFFERENCES),
        "different_members": sorted(EXPECTED_DIFFERENCES),
        "normal_manifest_and_features_equal_after_version_mask": True,
        "development_dependency_difference": "1.14.1 removes dev-only hex-literal; development lockfiles are not target locks",
        "impl_core_comparison": "equal after removing doc comments and canonicalizing the redundant unsafe block/trailing comma",
        "traits_comparison": "equal after evaluating target_has_atomic=ptr=true and canonicalizing the Arc import",
        "license": "MIT OR Apache-2.0",
        "license_sha256": LICENSE_SHA256,
        "vcs_revision": VCS_REVISION,
    }


def compare_retained_bodies(data: bytes) -> list[dict]:
    comparison = json.loads((LINK_PACKET / "linked-comparison.json").read_text(encoding="utf-8"))
    assert comparison["target_sha256"] == TARGET_SHA256
    archive = comparison["archives"]["const-hex-1.14.0"]
    assert archive == {
        "sha256": ARCHIVE_SHA256["1.14.0"],
        "license": "MIT OR Apache-2.0",
        "commit": VCS_REVISION["1.14.0"],
    }
    linked = (LINK_PACKET / "linked-code.bin").read_bytes()
    sections = elf_sections(data)
    text = sections[".text"]
    rows = []
    for record in comparison["records"]:
        if not any(build["unit"] == "const_hex" for build in record["builds"]):
            continue
        start, length, offset = record["start"], record["length"], record["offset"]
        assert text[3] <= start and start + length <= text[3] + text[5]
        target_body = data[text[4] + start - text[3]:text[4] + start - text[3] + length]
        source_body = linked[offset:offset + length]
        assert len(target_body) == len(source_body) == length
        assert sha(source_body) == record["sha256"], f"retained source body digest: {record['id']}"
        assert sha(target_body) == record["sha256"], f"target/source mismatch: {record['id']}"
        assert target_body == source_body, f"raw body mismatch: {record['id']}"
        rows.append({
            "id": record["id"],
            "start_va": start,
            "end_va": start + length,
            "bytes": length,
            "source_archive": "const-hex 1.14.0",
            "source_offset": offset,
            "sha256": record["sha256"],
            "raw_equal": True,
        })
    assert any(row["start_va"] == 0x167A9C0 and row["bytes"] == 571 for row in rows)
    return rows


def build_measurements() -> dict:
    target = TARGET.read_bytes()
    assert sha(target) == TARGET_SHA256, "target digest mismatch"
    members = {version: load_archive(version) for version in VERSIONS}
    bodies = compare_retained_bodies(target)
    locations = validate_locations(members, const_hex_locations(target))
    sources = compare_sources(members)
    return {
        "schema_version": 1,
        "issue": 11387,
        "task": "RE-002",
        "component": "foundation",
        "dependency": "const-hex",
        "target": "artifacts/node/115/hl-node",
        "target_sha256": TARGET_SHA256,
        "base_revision": BASE_REVISION,
        "coordinate_system": "ELF link-time virtual addresses; source_offset is a byte offset in retained linked-code.bin",
        "archive_sha256": ARCHIVE_SHA256,
        "source_comparison": sources,
        "retained_raw_body_rechecks": bodies,
        "location_rechecks": locations,
        "observations": {
            "raw_equal_const_hex_bodies": len(bodies),
            "raw_equal_const_hex_bytes": sum(row["bytes"] for row in bodies),
            "location_records": len(locations),
            "unique_location_coordinates": len({(row["file"], row["line"], row["column"]) for row in locations}),
            "releases_fitting_every_coordinate": list(VERSIONS),
        },
        "inference": {
            "version_status": "indistinguishable_on_linux_x86_64",
            "compatible_releases": list(VERSIONS),
            "exact_release": None,
            "lock_recommendation": "retain_1.14.0_or_1.14.1_range; no exact target pin is justified",
            "basis": "The target witnesses are shared, while release differences are metadata, development-only, doc/lint-only, or cfg-equivalent on x86-64.",
        },
        "limits": [
            "This is not a proof that #115 used an unmodified crate or a particular Cargo.lock.",
            "No private source revision, feature closure, complete crate body coverage, or whole-ELF identity is established.",
            "The retained complete-FDE boundaries and independent placements are imported evidence; this replay rechecks their raw target/source bytes and archive identity, not their original compiler run.",
            "The x86-64 conclusion does not extend to targets without pointer-width atomics.",
        ],
    }


def validate_document(document: dict) -> None:
    inference = document["inference"]
    assert inference["version_status"] == "indistinguishable_on_linux_x86_64"
    assert inference["compatible_releases"] == list(VERSIONS)
    assert inference["exact_release"] is None, "exact-release overclaim"
    assert "no exact target pin" in inference["lock_recommendation"]


def expect_rejection(name: str, function) -> None:
    try:
        function()
    except (AssertionError, KeyError, ValueError):
        print(f"CONTROL REJECTED: {name}")
    else:
        raise AssertionError(f"control was not rejected: {name}")


def require_digest(data: bytes, expected: str) -> None:
    assert sha(data) == expected, "digest mismatch"


def run_controls(document: dict) -> None:
    expect_rejection("wrong target digest", lambda: require_digest(TARGET.read_bytes(), "0" * 64))
    body = document["retained_raw_body_rechecks"][1]
    data = bytearray(TARGET.read_bytes())
    text = elf_sections(data)[".text"]
    data[text[4] + body["start_va"] - text[3]] ^= 1
    expect_rejection("one-bit target body corruption", lambda: compare_retained_bodies(bytes(data)))
    members = {version: load_archive(version) for version in VERSIONS}
    damaged = copy.deepcopy(members)
    damaged["1.14.1"]["src/lib.rs"] += b"\n"
    expect_rejection("unexpected archive source difference", lambda: compare_sources(damaged))
    damaged = copy.deepcopy(members)
    lines = damaged["1.14.1"]["src/lib.rs"].decode().split("\n")
    lines[560] = " " + lines[560]
    damaged["1.14.1"]["src/lib.rs"] = "\n".join(lines).encode()
    expect_rejection("source-location corruption", lambda: validate_locations(damaged, const_hex_locations(TARGET.read_bytes())))
    overclaim = copy.deepcopy(document)
    overclaim["inference"]["exact_release"] = "1.14.0"
    expect_rejection("exact-release overclaim", lambda: validate_document(overclaim))
    bad_arch = bytearray(TARGET.read_bytes())
    struct.pack_into("<H", bad_arch, 18, 183)
    expect_rejection("non-x86-64 target", lambda: elf_sections(bytes(bad_arch)))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="regenerate only measurements.json")
    parser.add_argument("--skip-controls", action="store_true")
    args = parser.parse_args()
    output = HERE / "measurements.json"
    if args.write:
        output.write_text(json.dumps(build_measurements(), indent=2) + "\n", encoding="utf-8")
    expected = build_measurements()
    actual = json.loads(output.read_text(encoding="utf-8"))
    assert actual == expected, "measurements.json is stale; run replay.py --write"
    validate_document(actual)
    print(f"TARGET VERIFIED: {TARGET_SHA256}")
    print(f"RAW BODY RECHECKS: {len(expected['retained_raw_body_rechecks'])} bodies / {expected['observations']['raw_equal_const_hex_bytes']} bytes")
    print(f"LOCATION RECHECKS: {len(expected['location_rechecks'])} records / {expected['observations']['unique_location_coordinates']} unique coordinates; both releases fit")
    print(f"SOURCE ARCHIVES: {expected['source_comparison']['archive_member_count']} members; differences={expected['source_comparison']['different_members']}")
    print("RESULT: const-hex 1.14.0 and 1.14.1 are not distinguishable by these Linux x86-64 #115 witnesses; exact_release=null")
    if not args.skip_controls:
        run_controls(actual)
    print(f"MEASUREMENTS SHA256: {sha(output.read_bytes())}")


if __name__ == "__main__":
    main()
