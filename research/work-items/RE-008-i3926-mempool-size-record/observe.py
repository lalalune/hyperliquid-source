"""Project size records from the existing consensus multistep test."""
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
    site = "checked += 1;"
    if text.count(site) != 1:
        raise ValueError("checkpoint")
    text = text.replace(site, "sizes_at(id, vote);\n        " + site)
    path = "../../../research/work-items/RE-008-node115-consensus-multistep-trace/trace.tsv"
    if text.count(path) != 1:
        raise ValueError("trace include")
    return text.replace(path, "trace.tsv") + "\n" + (HERE / "observe.rs").read_text(encoding="utf-8"), trace


def observe(out):
    deps = out / "app"
    subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--lib",
                    "--manifest-path", VOTE / "Cargo.toml", "--target-dir", deps,
                    "--message-format=short", "-j2"], cwd=ROOT, check=True)
    folder = out / "trace"
    folder.mkdir()
    main, data = fixture()
    (folder / "trace.tsv").write_bytes(data)
    (folder / "program.rs").write_text(main, encoding="utf-8")
    subprocess.run(["rustc", "+1.95.0", "--edition=2024", "--error-format=short", "--test",
                    "program.rs", "-Ldependency="+str(deps / "debug/deps"), "--extern",
                    "node115_consensus="+str(deps / "debug/libnode115_consensus.rlib"),
                    "-o", "trace-test"], cwd=folder, check=True)
    subprocess.run([folder / "trace-test", "--test-threads=1"], cwd=folder, check=True)
    observations = (folder / "observed.tsv").read_bytes()
    print("321 steps", len(observations.splitlines()), "size records", len(observations), digest(observations))
    return observations


def fixture_key(label):
    """Same synthetic label pattern as h(label) in the recorded trace harness."""
    raw = label.encode("ascii")
    return bytes(((i*29) & 255) ^ raw[i % len(raw)] for i in range(32)).hex()


LOCAL = HERE.parent / "RE-008-i3926-mempool-event-reports/observed.tsv"


def labels(row, name):
    field = row["pending"] if name == "pending" else row["batches"]
    for group in field.split("|"):
        key, _, values = group.partition(":")
        if key == name or name == "pending":
            return [v.split("/")[0] for v in values.split(",") if v not in ("", "-")]
    return []


def timestamp(arrival):
    date, seconds, nanos = arrival
    if date != 0xFD55EA or not 0 <= seconds < 86400 or not 0 <= nanos < 10**9:
        raise ValueError("trace timestamp")
    stamp = f"2026-12-16T{seconds//3600:02}:{seconds//60%60:02}:{seconds%60:02}"
    if nanos:
        digits = 3 if nanos % 1_000_000 == 0 else 6 if nanos % 1000 == 0 else 9
        stamp += "." + f"{nanos:09}"[:digits]
    return stamp


COLUMNS = ("committed_tx_hashes", "proposable_txs", "unproposable_txs",
           "blocks", "certified_hashes", "rpc_requests")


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
    lines, output = [], []
    scenario = None
    for row in trace:
        step, event, data = row["id"], row["step"], row["input"]
        if scenario != step[0]:
            scenario = step[0]
            items = {}
        if event == "batch" and data.startswith("first:"):
            for cell in data.split(":", 1)[1].split(","):
                fields = cell.split("/")
                when = tuple(int(x, 0) for x in fields[5].split(":"))
                items[fields[0]] = (fixture_key(fields[0]), when)
        if event == "addtx" and step in admissions:
            insert, = [msg.split(":") for msg in row["effects"].split(";") if msg.startswith("inserted:")]
            items[insert[1]] = admissions[step], tuple(int(x, 0) for x in insert[2:5])
        primary = labels(row, "first")
        certified = row["certified"].split(":", 1)[1]
        counts = [len(labels(row, group)) for group in ("committed", "first", "second", "pending")]
        counts += [len(certified.split(",")) if certified != "-" else 0, 0]
        # The pending batch view gives the original map order. Keep that order on ties.
        arrivals = sorted((items[name] for name in primary), key=lambda pair: pair[1])
        text = ",".join(f"{key}/{day}/{s}/{n}" for key, (day, s, n) in arrivals) or "-"
        lines.append("\t".join([step, *map(str, counts), text])+"\n")
        stats = [[name, value] for name, value in zip(COLUMNS, counts, strict=True)]
        ordered = [["0x"+key, timestamp(when)] for key, when in arrivals]
        output.append(json.dumps([TIME, ["Size stats", stats, ordered]], separators=(",", ":"))+"\n")
    if "".join(lines).encode() != observed:
        got = observed.decode().splitlines(keepends=True)
        first = next((i for i, (a, b) in enumerate(zip(got, lines)) if a != b), min(len(got), len(lines)))
        raise ValueError(f"checkpoint {first} differs")
    return "".join(output).encode()
