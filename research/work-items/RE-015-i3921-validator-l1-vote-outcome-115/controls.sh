#!/bin/bash
# Source faults in the info-api validatorL1Votes `O` writer: each must fail
# validator_l1_vote_outcome_115. Restores the file after each one. Run from the repository root.
set -u
T="env CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/info-api/Cargo.toml --test validator_l1_vote_outcome_115"
mkdir -p work
fault() {
    cp "$1" work/control.orig
    python3 - "$1" "$2" "$3" <<'PY'
import sys
path, old, new = sys.argv[1], sys.argv[2].encode().decode("unicode_escape"), sys.argv[3].encode().decode("unicode_escape")
s = open(path).read()
assert s.count(old) == 1, old
open(path, "w").write(s.replace(old, new))
PY
}
check() {
    if $T 2>&1 | grep -q "test result: FAILED"; then echo "control $2: rejected"; else echo "control $2: SURVIVED"; fi
    cp work/control.orig "$1"
}
E=src/info-api/src/response/extended.rs
# The operation written without the outer {"O": ..} object.
fault $E '                out.push_str(r#"{"O":"#);\n                op.write_json(out);\n                out.push(\x27}\x27);' '                op.write_json(out);'
check $E no-O-wrapper
# Description operations write their number as a string.
fault $E '{{"{tag}":{{"{key}":{n},"description":"#' '{{"{tag}":{{"{key}":"{n}","description":"#'
check $E quoted-number
# Sub-deployer flag written as 0/1.
fault $E 'r#","allowed":{}}}"#, r.allowed)' 'r#","allowed":{}}}"#, r.allowed as u8)'
check $E allowed-as-integer
# Last sub-deployer variant named like the operation kind.
fault $E 'Self::SettleQuestion => "settleQuestion",' 'Self::SettleQuestion => "settleQuestion2",'
check $E sub-deployer-name
# Settlement rows written in reverse of the stored order.
fault $E '                for (i, s) in outcome_settlements.iter().enumerate() {' '                for (i, s) in outcome_settlements.iter().rev().enumerate() {'
check $E settlement-order
# details written before settleFraction.
fault $E '        let _ = write!(out, r#"{{"outcome":{},"settleFraction":"#, self.outcome);\n        write_json_str(out, &self.settle_fraction);\n        out.push_str(r#","details":"#);\n        write_json_str(out, &self.details);' '        let _ = write!(out, r#"{{"outcome":{},"details":"#, self.outcome);\n        write_json_str(out, &self.details);\n        out.push_str(r#","settleFraction":"#);\n        write_json_str(out, &self.settle_fraction);'
check $E details-first
# Template role written after the text pair.
fault $E '        out.push_str(r#","role":"#);\n        self.role.write_json(out);\n        out.push_str(r#","nameAndDescription":"#);\n        write_str_pair(out, &self.name_and_description);\n        out.push_str(r#","keywordToHint":"#);' '        out.push_str(r#","nameAndDescription":"#);\n        write_str_pair(out, &self.name_and_description);\n        out.push_str(r#","role":"#);\n        self.role.write_json(out);\n        out.push_str(r#","keywordToHint":"#);'
check $E template-role-order
# Keyword hints written without their type.
fault $E '            let _ = write!(out, r#","{}"]"#, hint.as_str());' '            let _ = hint;\n            out.push(\x27]\x27);'
check $E template-hint-dropped
# The fee scale of a priced instance written as a bare number.
fault $E '        out.push_str(r#","deployerFeeScale":"#);\n        write_json_str(out, scale);' '        out.push_str(r#","deployerFeeScale":"#);\n        out.push_str(scale);'
check $E fee-scale-unquoted
# Values sorted by keyword instead of kept in the map order.
fault $E '    write_items(out, values, write_str_pair);' '    let mut values = values.to_vec();\n    values.sort();\n    write_items(out, &values, write_str_pair);'
check $E instance-values-sorted
git diff --stat -- $E
echo controls done
