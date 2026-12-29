"""Run both build configurations against the same #115 signer evidence."""
import subprocess

from compare_hashes import BUILD, PRIOR, entries, require, sha


def main():
    entries.BUILD = BUILD
    entries.main()
    rows = [s.split("\t") for s in (PRIOR/"entries.tsv").read_text(encoding="utf-8").splitlines()[1:]]
    require(len(rows) == 98 and all(len(row) == 18 for row in rows), "fixture inventory")
    fixtures = "".join(" ".join(row[:12])+"\n" for row in rows)
    want = "".join(" ".join(row[12:])+"\n" for row in rows)
    for i in (1, 2):
        for profile in (".", "field"):
            exe = BUILD/str(i)/profile/"signing"
            actual = subprocess.check_output([exe], input=fixtures, text=True)
            require(actual == want, (i, profile, "digest or recovery"))
            print(i, "standard" if profile == "." else profile,
                  "294 digests and recoveries, 100 field names", sha(actual.encode()))


if __name__ == "__main__":
    main()
