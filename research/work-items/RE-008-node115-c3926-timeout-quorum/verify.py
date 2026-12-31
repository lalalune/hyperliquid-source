"""RE-008 #3926. Rebuild the timeout quorum handler and compare the whole #115 FDE."""
from concurrent.futures import ThreadPoolExecutor
import importlib.util
import json
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("advance", HERE.parent / "RE-008-node115-c3926-round-advance/verify.py")
advance = importlib.util.module_from_spec(spec)
spec.loader.exec_module(advance)  # also selects its build: 16 codegen units, with chrono
publisher, admission, base = advance.publisher, advance.admission, advance.base
from verify import Target, SHA, ROOT, check, sha

call, imported, data = publisher.call, publisher.imported, base.data
START, SIZE = 0x2e112f0, 2059
QUORUM_SITE, SIGNED_SITE, TOTAL_SITE = 0x6451b58, 0x649cd70, 0x649cd58
STAKES, QUORUM, CERTIFY = 0x64e64b0, 0x64e8780, 0x64e8788
base.LOCATIONS = {QUORUM_SITE: ("node/src/consensus/state.rs", 1193, 32),
                  SIGNED_SITE: ("node/src/consensus/validator_stakes.rs", 30, 15),
                  TOTAL_SITE: ("node/src/consensus/validator_stakes.rs", 26, 15)}
base.SLOTS = {0x64df4c0: 0x1680cab, STAKES: 0x595e5c0, QUORUM: 0x595bc40, CERTIFY: 0x5960010}

NEXT = call("btree..map..Iter$LT$K$C$V$GT$$u20$as$u20$core..iter..traits..iterator..Iterator$GT$4next", 0x238e850)
HANDLER = ("out", "act on the timeouts of a round", r"server5State11on_timeouts17h", START, SIZE, [
    NEXT, NEXT, imported("Selector6stakes", STAKES),
    call("BTreeSet$LT$T$GT$$u20$as$u20$core..iter..traits..collect..FromIterator", 0x22bce50),
    data(SIGNED_SITE), call("server6weight3sum", 0x4e44c00), data(TOTAL_SITE), call("server6weight3sum", 0x4e406f0),
    data(QUORUM_SITE), imported("Selector6quorum", QUORUM), call("State12send_timeout", 0x2e154e0),
    call("spec_from_iter_nested", 0x2351d60), imported("server2Tc3new", CERTIFY), base.COPY,
    call("State7advance", 0x2e19920), call("State7propose", 0x2e13ea0),
    call("IntoIter$LT$K$C$V$C$A$GT$10dying_next", 0x2447f90),
    call("BTreeMap$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop", 0x246e3a0), base.RESUME, base.CLEANUP])
base.FUNCTIONS = [HANDLER]
# Source edits that must break the match.
CONTROLS = {
    "voters collected in place": (
        "stakes.known(&self.timeouts.votes)",
        "self.timeouts.votes.iter().filter_map(|(key, _)| stakes.get(key).map(|_| *key)).collect::<BTreeSet<_>>()"),
    "epoch read in the call": ("let epoch = best.epoch;\n        let stakes = self.selector.stakes(epoch)?;",
                               "let stakes = self.selector.stakes(best.epoch)?;"),
    "certificate passed in place": ("{ self.enter(tc); }",
                                    "{ if self.advance(tc.round, Some(tc)) { self.propose(); } }"),
    "visible outside the crate": ("    fn on_timeouts(", "    pub fn on_timeouts("),
    "map iterator without its own step": (
        "fn next(&mut self) -> Option<Self::Item> { self.0.next() }",
        "#[inline]\n        fn next(&mut self) -> Option<Self::Item> { self.0.next() }"),
    "twice the signed stake": ("saturating_mul(3)", "saturating_mul(2)"),
}
publisher.HERE = admission.HERE = base.HERE = HERE
publisher.START, publisher.SIZE, publisher.PUBLISH = START, SIZE, HANDLER
publisher.CONTROLS, publisher.FIXES = CONTROLS, {}


def main():
    (ROOT / "work").mkdir(exist_ok=True)
    target = Target()
    known = base.facts(target)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as one, tempfile.TemporaryDirectory(dir=ROOT / "work") as two, \
            ThreadPoolExecutor(3) as workers:
        one, two = Path(one), Path(two)
        for tmp in (one, two):
            advance.dependencies(tmp)
        first, second = workers.map(admission.compile_model, (one, two))
        edited = list(workers.map(publisher.compile_edit, [one]*len(CONTROLS), CONTROLS))
    base.build = lambda: {"out": first}
    records, code = base.rebuild(target)
    base.build = lambda: {"out": second}
    check((records, code) == base.rebuild(target), "two fresh builds")
    record, = records
    publisher.distinct(first)
    controls = {name: publisher.control(target, blobs, CONTROLS[name])
                for name, blobs in zip(CONTROLS, edited, strict=True)}
    result = dict(target_sha256=SHA, vendors=base.VENDORS, manifest=base.MANIFEST, builds=base.BUILDS,
                  source_sha256={p.name: sha(p.read_bytes()) for p in sorted((HERE / "source").iterdir())},
                  **known, controls=controls, records=records)
    for name, text in (("records.json", json.dumps(result, indent=1, sort_keys=True)), ("rebuilt.hex", code.hex())):
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_text(text+"\n")
        check((HERE / name).read_text() == text+"\n", name)
    c = record["comparison"]
    print(hex(START), record["role"], c["bytes"], "bytes,", c["raw_equal_bytes"], "raw,",
          len(record["relocations"]), "edges")
    for name, found in controls.items():
        print("control:", name, found["size"])
    print(f"PASS #115 timeout quorum handler, 1 FDE, {SIZE} bytes, {SIZE} corruption controls, two builds, "
          f"{len(CONTROLS)} source controls")


if __name__ == "__main__":
    main()
