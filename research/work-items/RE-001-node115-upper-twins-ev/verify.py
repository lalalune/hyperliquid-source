#!/usr/bin/env python3
"""Offline checks (evidence-relocation variant: rows come from the sibling packet's own comparison records) for the upper-half masked-twin windows (no rebuild needed).

1. Recheck every target/source digest, relocation qualification, and every
   recorded code edge (decoded at its site) and data slot against node #115.
2. Each reused body equals its sibling window's pinned source excerpt.
3. Negative controls: flipping one non-relocation byte of each body, and
   comparing each twin with an unrelated body of equal length when one exists,
   must fail relocation qualification.
"""
import hashlib, json, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import build  # noqa: E402
from build import compare, text, sha, sib_source, edge_ok, BIN, DATA_DELTA  # noqa: E402
import struct  # noqa: E402

EXPECTED_OFFLINE_LOG_EXACT = ['$ git rev-parse HEAD (selection base)', 'e778788939c193b9249a43b9c8dc6b8e35547770', '$ python3 work/prsodd/clus.py   (clusters, bytes, unregistered upper-half twins sharing a masked key with a registered window)', '142 78227 453', '$ python3 work/prsodd/twins.py  (twins qualifying with registry relocation rows - left to the next standard round - , bytes, non-qualifying)', "184 46887 Counter({'nq': 269})", '$ python3 work/prsodd/twins_ev.py  (remaining unregistered twins retried with sibling evidence-recorded relocation rows; rows must also qualify the sibling itself)', "67 8802 [('nq', 202), ('q', 67)]", '$ exclusions: twins appearing as "start": N in other work-items', '2', '$ TW=/tmp/twins_ev.json python3 work/prsodd/callers.py', '64 5 0', '$ TW=/tmp/twins_ev.json python3 work/prsodd/mkpairs.py research/work-items/RE-001-node115-upper-twins-ev  (records, component==sibling component)', '65 Counter({True: 62, False: 3})', '$ python3 build.py', 'records 65 bytes 7090 bodies 22 3141', '$ python3 verify.py', 'records 65 bytes 7090 raw_equal 0 sites 207 same_resolved 177 controls rejected 89 / 89', 'sibling self-checks passed 65']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

EXPECTED_EDGES_JSON_EXACT = {'64038160': {'code': [], 'data': [105354712]}, '64042128': {'code': [[64073035, 64071008, 'call']], 'data': []}, '64119472': {'code': [[64101716, 64098448, 'call']], 'data': []}, '64542400': {'code': [[64426954, 64425936, 'call'], [64427009, 64425936, 'call']], 'data': []}, '72214368': {'code': [[71839968, 71838032, 'call']], 'data': []}, '72634144': {'code': [[72697267, 72697040, 'call'], [72697320, 72697040, 'call']], 'data': []}, '72697040': {'code': [[57203288, 57201536, 'call'], [63729664, 63729328, 'call'], [66118400, 66118272, 'call']], 'data': []}, '74303632': {'code': [[56369981, 56369872, 'call'], [56370094, 56369872, 'call'], [58450573, 58450464, 'call'], [58450686, 58450464, 'call'], [62401053, 62400944, 'call'], [62401166, 62400944, 'call'], [68311021, 68310912, 'call'], [68311134, 68310912, 'call'], [69030253, 69030144, 'call'], [69030366, 69030144, 'call'], [69030557, 69030448, 'call'], [69030670, 69030448, 'call'], [71093885, 71093776, 'call'], [71093998, 71093776, 'call']], 'data': []}, '74377856': {'code': [], 'data': [105462112]}, '74398640': {'code': [[51462936, 51456048, 'call'], [53124512, 53123360, 'call'], [53253202, 53249120, 'call'], [53461641, 53456928, 'call'], [53471427, 53466656, 'call'], [53616107, 53612784, 'call'], [53616173, 53612784, 'call'], [54102962, 54098880, 'call'], [54213843, 54209072, 'call']], 'data': []}, '75828608': {'code': [[78055074, 78054656, 'call'], [78055682, 78054656, 'call'], [78056666, 78054656, 'call'], [78056684, 78054656, 'call'], [79554315, 79549872, 'call']], 'data': []}, '75843776': {'code': [[79221666, 79221248, 'call'], [79222274, 79221248, 'call'], [79223258, 79221248, 'call'], [79223276, 79221248, 'call']], 'data': []}, '75935024': {'code': [[77488949, 77486784, 'call'], [77489224, 77486784, 'call']], 'data': []}, '75986352': {'code': [[77902048, 77895712, 'call']], 'data': []}, '75987776': {'code': [[76356259, 76350080, 'call'], [76358352, 76350080, 'call']], 'data': []}, '75993136': {'code': [[75713644, 75660912, 'call'], [75716547, 75660912, 'call'], [75720764, 75660912, 'call'], [75848305, 75845024, 'call'], [77454950, 77440032, 'call'], [77462481, 77440032, 'call']], 'data': []}, '75993184': {'code': [[75713586, 75660912, 'call'], [75716474, 75660912, 'call'], [75720688, 75660912, 'call'], [75848329, 75845024, 'call'], [77462258, 77440032, 'call'], [77462455, 77440032, 'call'], [79552716, 79549872, 'call'], [79554144, 79549872, 'call']], 'data': []}, '76003968': {'code': [[75713531, 75660912, 'call'], [75716404, 75660912, 'call'], [75720581, 75660912, 'call'], [75848365, 75845024, 'call'], [77462131, 77440032, 'call'], [77462416, 77440032, 'call'], [78656777, 78653264, 'call']], 'data': []}, '76015136': {'code': [[78658471, 78653264, 'call'], [79074444, 79071616, 'call'], [79075522, 79071616, 'call'], [79076272, 79071616, 'call']], 'data': []}, '81448000': {'code': [[93806388, 93805920, 'call'], [93857728, 93857248, 'call'], [93940309, 93940016, 'call'], [93968767, 93968512, 'call'], [94138690, 94138352, 'call']], 'data': []}, '81762096': {'code': [[81700511, 81695904, 'call']], 'data': []}, '81762144': {'code': [[81700535, 81695904, 'call']], 'data': []}, '81770016': {'code': [[81700571, 81695904, 'call']], 'data': []}, '82115344': {'code': [[82606325, 82604464, 'call'], [82606346, 82604464, 'call']], 'data': []}, '82125584': {'code': [[81939787, 81938912, 'call'], [81939845, 81938912, 'call'], [81958290, 81955808, 'call'], [81958337, 81955808, 'call']], 'data': []}, '83032832': {'code': [[83628266, 83626160, 'call']], 'data': []}, '83035312': {'code': [[83612526, 83610432, 'call'], [83612550, 83610432, 'call']], 'data': []}, '83039760': {'code': [[83628203, 83626160, 'call']], 'data': []}, '83040592': {'code': [[83612565, 83610432, 'call']], 'data': []}, '83042624': {'code': [[83612502, 83610432, 'call']], 'data': []}, '83044736': {'code': [[83676477, 83675152, 'call']], 'data': []}, '83058432': {'code': [[83628227, 83626160, 'call'], [83628251, 83626160, 'call']], 'data': []}, '83681680': {'code': [[84946836, 84946352, 'call']], 'data': []}, '84773984': {'code': [[94563248, 94563024, 'call'], [94563464, 94563024, 'call']], 'data': []}, '84866720': {'code': [[84780663, 84779232, 'call']], 'data': []}, '84877888': {'code': [[84941547, 84939520, 'call']], 'data': []}, '84987088': {'code': [[84949620, 84946352, 'call']], 'data': []}, '85143248': {'code': [[85999940, 85999456, 'call']], 'data': []}, '85747792': {'code': [[85755637, 85755456, 'call'], [85790396, 85783392, 'call']], 'data': []}, '85750720': {'code': [[85651897, 85651696, 'call'], [85790264, 85783392, 'call']], 'data': []}, '85751648': {'code': [[85652767, 85652592, 'call'], [85790309, 85783392, 'call']], 'data': []}, '85752336': {'code': [[85952891, 85950864, 'call']], 'data': []}, '86009040': {'code': [[86002724, 85999456, 'call']], 'data': []}, '86360576': {'code': [[86346346, 86346016, 'call']], 'data': []}, '86360640': {'code': [[86343566, 86343216, 'call']], 'data': []}, '87223952': {'code': [[88268692, 88268208, 'call']], 'data': []}, '88276560': {'code': [[88271476, 88268208, 'call']], 'data': []}, '88348976': {'code': [[90547188, 90546704, 'call']], 'data': []}, '90266624': {'code': [[81888253, 81888144, 'call'], [81888366, 81888144, 'call'], [83677869, 83677760, 'call'], [83677982, 83677760, 'call'], [85140285, 85140176, 'call'], [85140398, 85140176, 'call'], [92675901, 92675792, 'call'], [92676014, 92675792, 'call']], 'data': []}, '90416640': {'code': [[90127214, 90087472, 'call'], [90396862, 90393584, 'call'], [90437827, 90433200, 'call'], [90452017, 90448736, 'call']], 'data': [105547200]}, '90416688': {'code': [[90127188, 90087472, 'call'], [90396886, 90393584, 'call'], [90437851, 90433200, 'call'], [90452041, 90448736, 'call']], 'data': [105547320]}, '90441520': {'code': [[90531547, 90529520, 'call']], 'data': []}, '90626512': {'code': [[90549972, 90546704, 'call']], 'data': []}, '92135648': {'code': [[92139564, 92139440, 'call'], [92656492, 92656160, 'call'], [92656537, 92656160, 'call']], 'data': []}, '92154832': {'code': [[92087718, 92086784, 'call'], [92088221, 92087776, 'call']], 'data': []}, '95125088': {'code': [[95789828, 95789344, 'call']], 'data': []}, '95473376': {'code': [[95345642, 95344912, 'call'], [95345719, 95344912, 'call'], [95346474, 95345744, 'call'], [95346551, 95345744, 'call'], [95362967, 95362528, 'call'], [95363431, 95362992, 'call']], 'data': []}, '95512832': {'code': [[95750703, 95750544, 'call']], 'data': []}, '95519632': {'code': [[81734732, 81734560, 'call'], [85713692, 85713520, 'call'], [93653788, 93653616, 'call'], [93888956, 93887696, 'call'], [94046236, 94045360, 'call'], [94113964, 94113104, 'call'], [95524972, 95524800, 'call'], [95728988, 95728848, 'call']], 'data': []}, '95531504': {'code': [[95902037, 95900592, 'call'], [95902089, 95900592, 'call']], 'data': []}, '95548464': {'code': [[95738879, 95738720, 'call']], 'data': []}, '95554624': {'code': [[83029245, 83029200, 'call'], [83029325, 83029200, 'call'], [83033645, 83033600, 'call'], [83033725, 83033600, 'call']], 'data': []}, '95577728': {'code': [[95753227, 95751200, 'call']], 'data': []}, '95797040': {'code': [[95792624, 95789344, 'call']], 'data': []}, '96785563': {'code': [], 'data': [105650160]}}

def edges_json_exact_mismatch(value):
    return None if value == EXPECTED_EDGES_JSON_EXACT else 'edges.json'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')
if edges_json_exact_mismatch(_exact_json.load(open(_exact_dir / 'edges.json'))):
    raise AssertionError('edges.json exact mismatch')


doc = json.loads((HERE / "comparison.json").read_text())
blob = (HERE / "bodies.bin").read_bytes()
assert doc["target_sha256"] == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
by_len = dict()
for r in doc["records"]:
    S = blob[r["source_offset"]:r["source_offset"] + r["source_length"]]
    T = text(r["start"], r["end"])
    assert sha(S) == r["source_body_sha256"] and sha(T) == r["target_body_sha256"]
    assert sib_source(r["sibling_source"], r["source_length"]) == S
    c = compare(S, T, r["relocations"])
    assert c["relocation_qualified"] and c["bytes"] == r["bytes"]
    sb = text(r["sibling_start"], r["sibling_start"] + r["source_length"])
    assert compare(S, sb, r["relocations"])["relocation_qualified"], "evidence rows do not qualify the sibling itself"
    assert r["sibling_variant"].endswith("+evidence-relocations") and r["sibling_relocations"]["path"].endswith(".json")
    assert r["start"] >= 0x1419300 + 0x4fd7700 // 2, "outside upper half"
    for site, fde, kind in r["code_edges"]:
        assert edge_ok(site, kind, r["start"])
    for slot in r["data_slots"]:
        assert struct.unpack_from("<Q", BIN, slot - DATA_DELTA)[0] in (0, r["start"])
    assert r["code_edges"] or r["data_slots"]
    by_len.setdefault(r["source_length"], []).append((r, S, T))
fails = tried = 0
for group in by_len.values():
    for i, (r, S, T) in enumerate(group):
        masked = set(o + k for row in r["relocations"] for o in [row["offset"]] for k in range(4))
        j = next(k for k in range(len(S)) if k not in masked)
        bad = bytearray(S); bad[j] ^= 0xff
        tried += 1; fails += not compare(bytes(bad), T, r["relocations"])["relocation_qualified"]
        other = next((x for x in group if x[1] != S), None)
        if other:
            tried += 1; fails += not compare(other[1], T, r["relocations"])["relocation_qualified"]
assert fails == tried, (fails, tried)
same = sum(a == b for r in doc["records"] for _, a, b in r["site_values"])
sites = sum(len(r["site_values"]) for r in doc["records"])
print("records", len(doc["records"]), "bytes", sum(r["bytes"] for r in doc["records"]),
      "raw_equal", sum(r["raw_equal"] for r in doc["records"]),
      "sites", sites, "same_resolved", same, "controls rejected", fails, "/", tried)
print("sibling self-checks passed", len(doc["records"]))
