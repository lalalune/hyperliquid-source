"""Static replay for four #115 archive range task methods. From the repository root."""
import argparse
from bisect import bisect_left
from collections import Counter
from copy import deepcopy
import json
from pathlib import Path
import sys

import capstone
from held import HERE, OTHER, PC, SIZE, TABLE, HOLES, SHA, Hidden
from predict import View, constructor, core_inputs, dep, imported, predict
from project import check, encode, field, load, only, raw, sha, u
from extract import capture_all
from variants import variations
from byte_progress import compare

prev = imported("task_checks", OTHER/"verify.py")
PREFIX = "research/work-items/RE-009-i3910-taskslot42/"
ARTIFACTS = ["prior.json","objects.json","variants.json","predictions.json","placed.bin",
             "selection.json","final-plan.json","comparison.json"]
MODES = dict(p1="arch1",p16="arch16",l1="lib1",l2="lib2",l16="lib16",m1="mix1",
             r1="typed1",u1="users1")


def artifact(name,data,folder):
    if folder:
        (folder/name).write_bytes(data)
    else:
        check((HERE/name).read_bytes() == data, "drift "+name)
    print("PASS",name,sha(data))


def projections(folder):
    base, candidates = load(HERE/"objects.json"), load(HERE/"variants.json")
    if folder is not None:
        for label, actual, saved in (("objects",capture_all(folder),base),
                                     ("variants",variations(folder),candidates)):
            check(encode(actual) == encode(saved), "fresh ET_REL "+label)
    def logged(source, part):
        log = (HERE/(source+".log")).read_text().splitlines()
        check("host: x86_64-unknown-linux-gnu" in log and "release: 1.95.0" in log and
              "LLVM version: 22.1.2" in log and part["unit_sha256"]+"  "+part["unit"] in log,
              "compiler unit "+source)
    for f in (base["tasks"]["functions"] | base["tasks"]["descriptors"]).values():
        logged("rebuild", f)
    for f in base["archive"]["functions"].values():
        logged("lib1", f)
    for name, group in base["controls"].items():
        for part in group:
            logged(MODES[name], part)
    for name, group in candidates.items():
        for key, part in group.items():
            logged(MODES[name], part)
            check(part["raw"] == base["archive"]["functions"][key]["raw"],
                  "same unplaced "+key)
    check((HERE/"rebuild.log").read_bytes() == (OTHER/"tasks.log").read_bytes(),
          "unchanged library ET_REL digests")
    print("PASS", "fresh" if folder else "saved", "compiler projections",sha(encode(base)),sha(encode(candidates)))
    return base,candidates


def frame_fields(f):
    return {k:list(v) if isinstance(v,tuple) else v.hex() if isinstance(v,bytes) else v
            for k,v in f.items() if k in u.FIELDS}


def select(base, variants, first, fill):
    # Post-miss question. Does the *other* function in the same compilation
    # unit discriminate these four real outputs? Do not inspect target set_stage.
    elf = Hidden(fill)
    pcs = sorted(elf.fdes)
    i = bisect_left(pcs, PC["set_stage"])
    before, after = (elf.frame(pcs[j]) for j in (i-1,i))
    lo = before["fde"]+len(elf._record_bytes(before["fde"]))
    hi = after["fde"]
    cases, valid = {}, []
    for name, group in variants.items():
        check(len({v["unit_sha256"] for v in group.values()}) == 1, "same Rust compilation unit")
        stage, cell = group["set_stage"],group["cell"]
        check(field(stage,163) == field(cell,86) == field(group["stage"],74) ==
              field(group["core_stage"],64), "one Arc destructor")
        check(field(stage,177) == field(cell,97) == field(group["stage"],18) ==
              field(group["core_stage"],76), "one Result destructor")
        check(field(stage,284) == group["stage"]["symbols"][0] and
              field(cell,180) == group["core_stage"]["symbols"][0], "same local Stage graph")
        differences = {}
        for key in ("cell","stage","core_stage"):
            a = int(first["selected"]["archive."+key],16)
            f = frame_fields(elf.frame(a))
            v = group[key]["unwind"]
            differences[key] = [k for k in u.FIELDS if v[k] != f[k]]
            if differences[key]:
                check(key == "cell" and differences[key] == ["lsda"], "only Cell LSDA differs")
        n = 16+len(bytes.fromhex(stage["unwind"]["cfa"]))
        cell_pc = int(first["selected"]["archive.cell"],16)
        table = elf.frame(cell_pc)
        cell_diff = compare(bytes.fromhex(cell["unwind"]["lsda"]), table["lsda"], [])
        matches = n == hi-lo and not any(differences.values())
        if matches:
            valid.append(name)
        cases[name] = dict(cell=hex(cell_pc), cell_comparison=cell_diff, actual_cell_sites=table["sites"],
                           same_object=stage["unit"], unwind_differences=differences,
                           set_stage_fde_size=n, accepted=matches)
    choice = only(valid,"same-unit Cell and adjacent FDE gap")
    check(choice == "l16", "sixteen-unit variant")
    chosen = deepcopy(base)
    chosen["archive"]["functions"].update(variants[choice])
    # Rerun the complete linker with all four local compiler functions replaced
    # as a group. Poll, schedule and deallocation remain separate witnesses.
    bodies, second = predict(chosen,fill)
    check(second["expected"] == first["expected"] and first["bindings"] == second["bindings"],
          "no change to any code target or body")
    return chosen, bodies, second, dict(selected=choice,cases=cases,available=hi-lo,
                                       after=hex(pcs[i]),before=hex(pcs[i-1]),gap=[hex(lo),hex(hi)])


def users(elf,plan):
    view = View(elf)
    check(constructor(view)[1] == plan["constructor"], "constructors after reveal")
    route = dep.task(view,False)
    callbacks = route["callbacks"]
    check(route["table"] == hex(TABLE) and callbacks[4] == hex(PC["join"]) and
          callbacks[6] == hex(PC["shutdown"]), "two held-out RELATIVE entries")
    outside = []
    for key in ("inner","outer"):
        f = dep.Flow(view,int(route[key],16))
        site = only(f.sites,"one indirect cleanup")
        ret = dep.classify(f,site,{"range":route})
        check(ret["targets"] == [callbacks[4]] and ret["scope"] == "producer" and
              ret["mechanism"] == "task_method", "saved handle cleanup")
        outside.append(ret)
    wrong = list(callbacks)
    wrong[4],wrong[6] = wrong[6],wrong[4]
    check(wrong[4] != callbacks[4] and wrong[6] != callbacks[6], "distinct methods")
    # Apply the unchanged receiver analysis with the wrong table. Both paths
    # must move to the wrong callback and fail the address check.
    mutants = []
    for key in ("inner","outer"):
        f = dep.Flow(view,int(route[key],16))
        trial = dep.classify(f,only(f.sites,"one site"),{"range":dict(route,callbacks=wrong)})
        check(trial["targets"] == [callbacks[6]], "slot swap rejected")
        mutants.append(dict(pc=trial["pc"],wrong=trial["targets"]))
    return dict(path=route,producer_sites=outside,wrong_slot=mutants)

def mutations(body):
    for k in range(len(body)):
        bad = bytearray(body)
        bad[k] ^= 1
        check(compare(bad,body,[])["non_relocation_difference_offsets"] == [k], "mutation")
    return len(body)


def evaluate(chosen, bodies, first, final):
    # Only now load the target intact and read prior rows.
    elf = u.load_target()
    check(sha(elf.data) == SHA, "node #115 hash")
    prior = load(HERE/"prior.json")
    check(len(prior) == len(PC), "previous registry")
    route = users(elf,final)
    roots = core_inputs(chosen)[0]
    blob = b""
    records = []
    for (key,a),item in zip(PC.items(),prior,strict=True):
        old = item["row"]
        fn, code, n = roots[key], bodies[key], SIZE[key]
        observed = elf.body(a,n)
        check((old["start"],old["end"],old["target"],old["target_body_sha256"]) ==
              (a,a+n,"node115",sha(observed)) and elf.fdes[a]["end"] == a+n, "historical full extent")
        result = compare(code,observed,[])
        check(result["raw_equal"] and result["relocation_bytes"] == 0 and
              first["expected"][key] == sha(observed), "all original code predictions exact")
        previous = prev.history(old, observed, fn)
        fields = final["operands"][key]
        actual = prev.operands(dep.CS,a,observed,fields)
        negative = prev.negatives(a,observed,fn,fields,final)
        check({r["offset"] for r in negative["wrong_targets"]} == {k for k,*_ in fn["fields"]},
              "wrong link at every field")
        initial, plan = (v["frames"][key] for v in (first,final))
        frame = prev.frame_evidence(elf,a,fn,plan)
        check(plan["choices"] == initial["choices"] and plan["index"] == initial["index"],
              "unchanged FDE and header")
        f = elf.frame(a)
        idx = int(plan["index"]["address"],16)
        at = elf._offset(".eh_frame_hdr",idx)
        header = elf.data[at:at+8]
        check(header.hex() == plan["index"]["raw"], "complete index record")
        fde = elf._record_bytes(f["fde"])
        check(HOLES[key] == (idx,f["fde"],f["fde"]+len(fde),f["lsda_va"],
                             (f["lsda_va"]+len(f["lsda"])+3)&-4), "physical bounds match")
        first_lsda = compare(bytes.fromhex(initial["lsda_raw"]),f["lsda"],[])
        check(first_lsda["raw_equal"] == (key != "set_stage"), "retain first LSDA miss")
        negative.update(index_mutations=mutations(header), fde_mutations=mutations(fde),
                        lsda_mutations=mutations(f["lsda"]))
        frame.update(header=plan["index"],first_lsda=first_lsda, index_comparison=compare(
            bytes.fromhex(plan["index"]["raw"]),header,[]))
        print("PASS",hex(a),key,len(code),sha(code),"raw before",previous["result"]["raw_equal_bytes"],
              "masked",previous["result"]["relocation_bytes"],"fields",len(fields),
              "FDE",frame["fde"],"LSDA",frame["lsda"],"index",hex(idx))
        if not first_lsda["raw_equal"]:
            print("FIRST MISS",key,"one-unit LSDA",first_lsda["raw_difference_offsets"],
                  "16-unit exact with matching Cell and adjacent FDE gap")
        records.append(dict(id=old["id"],role=key,start=a,end=a+n,source_offset=len(blob),
                            length=n,source_length=n,component=old["component"],dependency=old["dependency"],
                            source_body_sha256=sha(code),target_body_sha256=sha(observed),
                            compiler_unit=fn["unit"],compiler_unit_sha256=fn["unit_sha256"],
                            compiler_section=fn["section"],compiler_symbols=fn["symbols"],
                            relocations=[],comparison=result,operands=actual,previous=previous,
                            unwind=frame,controls=negative))
        blob += code
    masks = sum(r["previous"]["result"]["relocation_bytes"] for r in records)
    before = sum(r["previous"]["result"]["raw_equal_bytes"] for r in records)
    kinds = Counter(v["kind"] for rows in final["operands"].values() for v in rows)
    wrong = sum(len(r["controls"]["wrong_targets"]) for r in records)
    extra = sum(sum(r["controls"][key+"_mutations"] for key in ("fde","lsda","index")) for r in records)
    check((len(blob),before,masks,sum(kinds.values())) == (1794,1516,287,71), "complete census")
    print("PASS placement",len(blob),"raw, no masks,",len(blob)-before,"new equal bytes,",masks,"prior mask")
    print("PASS",dict(sorted(kinds.items())),"wrong links",wrong,"code mutations",len(blob),
          "unwind and index mutations",extra)
    print("PASS two local cleanup calls, two producer-bound cleanups and two swapped-slot negatives")
    print("LIMIT archive and generic compiler shapes differ. No complete task or worker equivalence")
    return dict(node115_sha256=SHA, placed_sha256=sha(blob), first_sha256=sha(encode(first)),
                final_sha256=sha(encode(final)), prior_sha256=sha((HERE/"prior.json").read_bytes()),
                variants_sha256=sha((HERE/"variants.json").read_bytes()), methods=route, kinds=dict(kinds),
                records=records)


def propose(path, folder, report):
    windows = []
    for record, entry in zip(report["records"],load(HERE/"prior.json"),strict=True):
        old = entry["row"]
        check(record["id"] == old["id"] and old["target_body_sha256"] == record["source_body_sha256"],
              "unchanged identity")
        src = dict(path=PREFIX+"placed.bin",encoding="binary",offset=record["source_offset"],
                   length=record["length"],body_sha256=record["source_body_sha256"])
        row = dict(old,source=src,evidence=PREFIX+"comparison.json",prior_candidate=old,
                   boundary_basis="Complete STT_FUNC and Linux #115 FDE. Four methods and two vtable pointers withheld for independent placement. Raw comparison with no masks.",
                   source_kind="Rust 1.95.0 ThinLTO Tokio 1.53.1 archive range model" if record["role"] == "set_stage"
                     else "Rust 1.95.0 ThinLTO Tokio 1.53.1 generic blocking task")
        del row["relocations"]
        windows.append(row)
    digests = {PREFIX+k:sha(((folder if folder and k in ARTIFACTS[-3:] else HERE)/k).read_bytes())
               for k in ARTIFACTS}
    path.write_text(json.dumps(dict(windows=windows,data_windows=[],evidence_sha256=digests),indent=2)+"\n")
    print("PASS",len(windows),"preserved owners and full priors",sha(path.read_bytes()))


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--objects",type=Path,help="root containing cap, l1, l16 and the additional builds")
    parser.add_argument("--export",type=Path,help="existing scratch directory for comparison outputs")
    parser.add_argument("--propose",type=Path,help="private proposal from historical rows")
    args = parser.parse_args()
    print("Linux x86-64 #115",SHA,"Python",sys.version.split()[0],"Capstone",capstone.__version__)
    base,variants = projections(args.objects)
    bodies, first = predict(base,0)
    check((bodies,first) == predict(base,204), "first two fills")
    check(encode(first) == (HERE/"predictions.json").read_bytes() and
          b"".join(bodies.values()) == (HERE/"placed.bin").read_bytes(), "first freeze")
    print("PASS first frozen projection 00 and cc",sha(encode(first)))
    print("PASS frozen four-method code",sha((HERE/"placed.bin").read_bytes()))
    chosen,second,final,selection = select(base,variants,first,0)
    check(bodies == second and (chosen,second,final,selection) == select(base,variants,first,204),
          "independent variant replay, original code")
    for name,v in selection["cases"].items():
        print("MODEL",name,"Cell LSDA differences",v["cell_comparison"]["raw_difference_offsets"],
              "FDE",v["set_stage_fde_size"],"of",selection["available"],"selected",v["accepted"])
    artifact("selection.json",encode(selection),args.export)
    artifact("final-plan.json",encode(final),args.export)
    report = evaluate(chosen,bodies,first,final)
    artifact("comparison.json",encode(report),args.export)
    if args.propose:
        propose(args.propose,args.export,report)


if __name__ == "__main__":
    main()
