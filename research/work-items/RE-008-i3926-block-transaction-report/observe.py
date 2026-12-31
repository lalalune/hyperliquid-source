"""Sample pre-registration key order from the existing consensus multistep test."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
VOTE = ROOT / "src/node115-consensus"
TRACE = HERE.parent / "RE-008-node115-consensus-multistep-trace/trace.tsv"
TEST = VOTE / "tests/multistep_trace.rs"
TIME = "2026-12-16T00:12:57"


def digest(data):
    return sha256(data).hexdigest()


def fixture():
    source = TEST.read_bytes()
    # These reports were captured on traces A..I, the header and first 321 steps
    # of the file. Trace J (91 later steps) is outside this packet's observations.
    trace = b"".join(TRACE.read_bytes().splitlines(keepends=True)[:322])
    if digest(source) != "1675f556badf2e340dad37703b31e5341acd39a6e2bc7018154df77988902282":
        raise ValueError("integration test drift")
    if digest(trace) != "b6e290278c6f049e2b47ceba4d8f6977168055c9572d78510cdee146fdf3bb8c":
        raise ValueError("trace drift")
    text = source.decode()
    # The second test replays RE-008-i3926-pair23-A-mempool. Drop it here.
    first, last = "#[test]\nfn restricted_admission_and_commit_reclassification()", "fn check_trace("
    full = "check_trace(TRACE, 412);"
    if [text.count(s) for s in (first, last, full)] != [1, 1, 1]:
        raise ValueError("step count")
    text = text[:text.index(first)] + text[text.index(last):]
    text = text.replace(full, "check_trace(TRACE, 321);")
    site = "let report = vote.register_block(header);"
    if text.count(site) != 1:
        raise ValueError("registration site")
    text = text.replace(site, "record_keys(id, &header);\n                    " + site)
    path = "../../../research/work-items/RE-008-node115-consensus-multistep-trace/trace.tsv"
    if text.count(path) != 1:
        raise ValueError("trace include")
    return text.replace(path, "trace.tsv") + "\n" + (HERE / "observe.rs").read_text(), trace


def observe(out):
    deps = out / "app"
    subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--lib",
                    "--manifest-path", VOTE / "Cargo.toml", "--target-dir", deps,
                    "--message-format=short", "-j2"], cwd=ROOT, check=True)
    folder = out / "trace"
    folder.mkdir()
    main, data = fixture()
    (folder / "trace.tsv").write_bytes(data)
    (folder / "program.rs").write_text(main)
    subprocess.run(["rustc", "+1.95.0", "--edition=2024", "--error-format=short", "--test",
                    "program.rs", "-Ldependency="+str(deps / "debug/deps"), "--extern",
                    "node115_consensus="+str(deps / "debug/libnode115_consensus.rlib"),
                    "-o", "trace-test"], cwd=folder, check=True)
    subprocess.run([folder / "trace-test", "--test-threads=1"], cwd=folder, check=True)
    observations = (folder / "observed.tsv").read_bytes()
    print("321 steps", len(observations.splitlines()), "registration inputs", len(observations), digest(observations))
    return observations


def fixture_key(label):
    """Same synthetic label pattern as h(label) in the recorded trace harness."""
    raw = label.encode("ascii")
    return bytes(((i*29) & 255) ^ raw[i % len(raw)] for i in range(32)).hex()


LOCAL = HERE.parent / "RE-008-i3926-mempool-event-reports/observed.tsv"


def expected(observed):
    """Use the trace labels and previously captured admissions as an independent oracle."""
    import csv
    trace = list(csv.DictReader(fixture()[1].decode("ascii").splitlines(), delimiter="\t"))
    # I uses transaction identifiers from the earlier, separately pinned admission replay.
    local = LOCAL.read_bytes()
    if digest(local) != "96f622c1f2bbb95cd2aca6342e9ba589da2b8168127ed6217efbe6c4d922058a":
        raise ValueError("admission observations")
    admissions = {step: key for step, kind, key, *_ in
                  (r.split("\t") for r in local.decode("ascii").splitlines()) if kind == "local"}
    lines, entries, groups = [], [], {}
    for row in trace:
        step, event, data = row["id"], row["step"], row["input"]
        scenario = step[0]
        if scenario not in groups:
            identifiers = {}
            groups[scenario] = []
        if event == "addtx" and step in admissions:
            identifiers[data.split("/", 1)[0]] = admissions[step]
        if event != "register":
            continue
        block = fixture_key(data.split(":", 1)[0])
        _, has_items, keys = data.partition(":tx=")
        items = [identifiers.get(key, fixture_key(key)) for key in keys.split(",")] if has_items else []
        lines.append("\t".join((step, block, ",".join(items) or "-"))+"\n")
        pair = ["0x"+block, ["0x"+key for key in items]]
        entries.append(pair)
        groups[scenario].append(pair)
    if "".join(lines).encode() != observed:
        raise ValueError("pre-registration order or keys")
    # The trace supplies individual inputs. Use additional synthetic
    # groupings to exercise the same writer with more than one block.
    cases = [[pair] for pair in entries] + [rows for rows in groups.values() if rows] + [entries]
    out = [json.dumps([TIME, ["handle_blocks_and_txs", case]], separators=(",", ":"), sort_keys=True)+"\n"
           for case in cases]
    return "".join(out).encode()
