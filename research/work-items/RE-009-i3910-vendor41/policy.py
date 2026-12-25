"""Check proposed identities against the current inline registry and shards."""
from pathlib import Path
import struct
import json
from elftools.elf.elffile import ELFFile

from proposal import rows, HOME, HERE, sha
from outside import TARGET, DIGEST
from scan import audit, check, PRIORS, report
from census_evidence import owned_repeat_extents, repeats_owned_window
from byte_progress import compare_data, compare


def check_claims(proposed):
    if sha(TARGET.read_bytes())!=DIGEST:
        raise ValueError("wrong #115 digest")
    with TARGET.open("rb") as handle:
        image = ELFFile(handle)
        slots = {a:(info&0xffffffff,val) for a,info,val in
                 struct.iter_unpack("<QQq",image.get_section_by_name(".rela.dyn").data())}
        for category in ("windows","data_windows"):
            for row in proposed[category]:
                source = row["source"]
                path = HERE/Path(source["path"]).relative_to(HOME)
                n = source["length"]
                buf = path.read_bytes()[source["offset"]:source["offset"]+n]
                section = image.get_section_by_name(row.get("section",".text"))
                start = row.get("start",row.get("address"))
                offset = start-section["sh_addr"]
                if offset<0 or offset+n>section["sh_size"] or len(buf)!=n:
                    raise ValueError("invalid claim extent")
                handle.seek(section["sh_offset"]+offset)
                target = handle.read(n)
                if category=="windows":
                    pointer=row.get("relocations")
                    residual=[]
                    if pointer:
                        residual=json.loads((HERE/"comparison.json").read_bytes())
                        for part in pointer["pointer"]:
                            residual=residual[part]
                    result = compare(buf,target,residual)
                else:
                    result = compare_data(buf,target,[],slots,start)
                    if any(start-i in slots for i in range(1,8)):
                        raise ValueError("overlap with dynamic relocation")
                wanted=8 if start==0x3244cc0 else 0
                if (not result["relocation_qualified"] or result["relocation_bytes"]!=wanted or
                        (not wanted and not result["raw_equal"]) or
                        sha(target)!=row["target_body_sha256"] or sha(buf)!=source["body_sha256"]):
                    raise ValueError("masked, moved or incorrect claim")
    print("PASS 17 spans against #115, exactly two unresolved code fields, no DATA slots")


def validate(current, proposed):
    check(current,proposed)
    if len(proposed["windows"]) != len(PRIORS):
        raise ValueError("repeated identity")
    ext = owned_repeat_extents(Path.cwd(),proposed,"node115-")
    if len(ext)!=15:
        raise ValueError("extent overlap")
    for r in proposed["windows"]:
        if not repeats_owned_window(ext,r,r["start"],r["end"]):
            raise ValueError("prior ownership")
    # Reject any unsupported changes to the data extent or held-out mask.
    if proposed != rows():
        raise ValueError("noncanonical substitution")


def reject(callback):
    try:
        callback()
    except ValueError:
        return
    raise ValueError("unrejected ownership change")


if __name__ == "__main__":
    current = audit()
    report(current)
    proposal = rows()
    validate(current,proposal)
    check_claims(proposal)
    by_id={row["id"]:row for row in proposal["windows"]}
    after_code=[(path,by_id[old["id"]]) for path,old in current[0]]
    after_data=dict(current[1])
    for row in proposal["data_windows"]:
        after_data[row["address"]]=[("local proposal",row)]
    validate((after_code,after_data),proposal)
    print("PASS prospective post-integration ownership projection")
    split = rows("code"),rows("data")
    if proposal != {key:split[0][key]+split[1][key] for key in ("windows","data_windows")} | {
            "evidence_sha256":split[0]["evidence_sha256"] | split[1]["evidence_sha256"]}:
        raise ValueError("nonadditive split")
    print("PASS 15 historical code identities and 76 independently placed writer metadata bytes")
    tests = 0
    for old in proposal["windows"]:
        for k,new in (("id","unowned"),("start",old["start"]+1),("end",old["end"]+1),
                      ("target_body_sha256","0"*64),("component","storage"),
                      ("dependency","other"),("prior_candidate",{})):
            changed = [dict(w,**{k:new}) if w is old else w for w in proposal["windows"]]
            reject(lambda:validate(current,dict(proposal,windows=changed)))
            tests += 1
    for old in proposal["data_windows"]:
        for k,new in (("address",old["address"]+1),("size",old["size"]+1),("component","storage"),
                      ("target_body_sha256","0"*64)):
            changed = [dict(w,**{k:new}) if w is old else w for w in proposal["data_windows"]]
            reject(lambda:validate(current,dict(proposal,data_windows=changed)))
            tests += 1
        conflict = dict(current[1])
        conflict[old["address"]] = [("other",dict(old,id="other"))]
        reject(lambda:validate((current[0],conflict),proposal))
        tests += 1
    reject(lambda: validate((current[0]+[current[0][0]],current[1]),proposal))
    reject(lambda: validate(current,dict(proposal,windows=proposal["windows"][:-1])))
    print("PASS",tests+2,"owner, extent, digest, collision and prior controls")
