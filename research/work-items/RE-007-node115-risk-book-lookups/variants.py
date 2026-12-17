"""Write one source variant of src/node115-risk-book-lookups/src/main.rs (side_of shapes).

usage: variants.py FORM OUT   (FORM in: branches_id_of branches_direct_get side_variable side_option_map side_match_guard tuple_side_first)
branches_id_of is the committed form.
"""
import json
import sys
from pathlib import Path

FORMS = json.loads(r"""{
 "branches_id_of": {},
 "branches_direct_get": {
  "    let Some(id) = book.id_of(key) else {": "    let Some(&id) = book.ids.get(&key) else {"
 },
 "side_variable": {
  "    if row.key_a == key {\n        Ok(Some((id, Side::A)))\n    } else if row.key_b == key {\n        Ok(Some((id, Side::B)))\n    } else {\n        Err(LookupError::E2)\n    }": "    let side = if row.key_a == key {\n        Side::A\n    } else if row.key_b == key {\n        Side::B\n    } else {\n        return Err(LookupError::E2);\n    };\n    Ok(Some((id, side)))"
 },
 "side_option_map": {
  "    if row.key_a == key {\n        Ok(Some((id, Side::A)))\n    } else if row.key_b == key {\n        Ok(Some((id, Side::B)))\n    } else {\n        Err(LookupError::E2)\n    }": "    let side = if row.key_a == key { Some(Side::A) } else if row.key_b == key { Some(Side::B) } else { None };\n    side.map(|s| Some((id, s))).ok_or(LookupError::E2)"
 },
 "side_match_guard": {
  "    if row.key_a == key {\n        Ok(Some((id, Side::A)))\n    } else if row.key_b == key {\n        Ok(Some((id, Side::B)))\n    } else {\n        Err(LookupError::E2)\n    }": "    let side = match key {\n        k if k == row.key_a => Side::A,\n        k if k == row.key_b => Side::B,\n        _ => return Err(LookupError::E2),\n    };\n    Ok(Some((id, side)))"
 },
 "tuple_side_first": {
  "Ok(Some((id, Side::A)))": "Ok(Some((Side::A, id)))",
  "Ok(Some((id, Side::B)))": "Ok(Some((Side::B, id)))",
  "Result<Option<(u64, Side)>, LookupError>": "Result<Option<(Side, u64)>, LookupError>"
 }
}""")
crate = Path(__file__).resolve().parents[3] / "src" / "node115-risk-book-lookups"
text = (crate / "src" / "main.rs").read_text()
for old, new in FORMS[sys.argv[1]].items():
    assert old in text, old
    text = text.replace(old, new)
Path(sys.argv[2]).write_text(text)
