"""Write one source variant of src/node115-risk-book-lookups/src/main.rs (side_of shapes).

usage: variants.py FORM OUT   (FORM in: option_once_id_of branches_id_of branches_direct_get side_variable side_option_map side_match_guard tuple_side_first)
option_once_id_of is the committed form.
"""
import json
import sys
from pathlib import Path

FORMS = json.loads(r"""{
 "option_once_id_of": {},
 "branches_id_of": {
  "    let side = if row.key_a == key {\n        Some((id, Side::A))\n    } else if row.key_b == key {\n        Some((id, Side::B))\n    } else {\n        return Err(LookupError::E2);\n    };\n    Ok(side)": "    if row.key_a == key {\n        Ok(Some((id, Side::A)))\n    } else if row.key_b == key {\n        Ok(Some((id, Side::B)))\n    } else {\n        Err(LookupError::E2)\n    }"
 },
 "branches_direct_get": {
  "    let Some(id) = book.id_of(key) else {": "    let Some(&id) = book.ids.get(&key) else {",
  "    let side = if row.key_a == key {\n        Some((id, Side::A))\n    } else if row.key_b == key {\n        Some((id, Side::B))\n    } else {\n        return Err(LookupError::E2);\n    };\n    Ok(side)": "    if row.key_a == key {\n        Ok(Some((id, Side::A)))\n    } else if row.key_b == key {\n        Ok(Some((id, Side::B)))\n    } else {\n        Err(LookupError::E2)\n    }"
 },
 "side_variable": {
  "    let side = if row.key_a == key {\n        Some((id, Side::A))\n    } else if row.key_b == key {\n        Some((id, Side::B))\n    } else {\n        return Err(LookupError::E2);\n    };\n    Ok(side)": "    let side = if row.key_a == key {\n        Side::A\n    } else if row.key_b == key {\n        Side::B\n    } else {\n        return Err(LookupError::E2);\n    };\n    Ok(Some((id, side)))"
 },
 "side_option_map": {
  "    let side = if row.key_a == key {\n        Some((id, Side::A))\n    } else if row.key_b == key {\n        Some((id, Side::B))\n    } else {\n        return Err(LookupError::E2);\n    };\n    Ok(side)": "    let side = if row.key_a == key { Some(Side::A) } else if row.key_b == key { Some(Side::B) } else { None };\n    side.map(|s| Some((id, s))).ok_or(LookupError::E2)"
 },
 "side_match_guard": {
  "    let side = if row.key_a == key {\n        Some((id, Side::A))\n    } else if row.key_b == key {\n        Some((id, Side::B))\n    } else {\n        return Err(LookupError::E2);\n    };\n    Ok(side)": "    let side = match key {\n        k if k == row.key_a => Side::A,\n        k if k == row.key_b => Side::B,\n        _ => return Err(LookupError::E2),\n    };\n    Ok(Some((id, side)))"
 },
 "tuple_side_first": {
  "    let side = if row.key_a == key {\n        Some((id, Side::A))\n    } else if row.key_b == key {\n        Some((id, Side::B))\n    } else {\n        return Err(LookupError::E2);\n    };\n    Ok(side)": "    if row.key_a == key {\n        Ok(Some((Side::A, id)))\n    } else if row.key_b == key {\n        Ok(Some((Side::B, id)))\n    } else {\n        Err(LookupError::E2)\n    }",
  "Result<Option<(u64, Side)>, LookupError>": "Result<Option<(Side, u64)>, LookupError>"
 }
}""")
crate = Path(__file__).resolve().parents[3] / "src" / "node115-risk-book-lookups"
text = (crate / "src" / "main.rs").read_text()
for old, new in FORMS[sys.argv[1]].items():
    assert old in text, old
    text = text.replace(old, new)
Path(sys.argv[2]).write_text(text)
