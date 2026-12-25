//! Arrays that #115 keeps as ordered maps and sets inside an action. The body
//! reader 0x38d96c0 sorts them, refuses a repeated map key and drops a repeated
//! set element, so the signed form does not depend on the order in the input.
//! See RE-010-i3912-signed-body-order for the vectors.
use super::{Head, Pack, DEPTH};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// Pairs of a key and a value.
    Map,
    Set,
    /// A set of `power-address-address` texts, by the number and then the text.
    Profiles,
}
use Kind::{Map, Profiles, Set};

/// Type name, path of the array in the named form, and kind. `[]` is any
/// element of an array.
const SORTED: &[(&str, &str, Kind)] = &[
    ("ForceIncreaseEpochAction", "validatorsAndSignatures", Map),
    ("NetChildVaultPositionsAction", "assets", Set),
    ("NetChildVaultPositionsAction", "childVaultAddresses", Set),
    ("SetGlobalAction", "externalPerpPxs", Map),
    ("SignValidatorSetUpdateAction", "validatorSet.profiles", Profiles),
    ("VoteEthFinalizedValidatorSetUpdateAction", "validatorSet.profiles", Profiles),
    ("VoteGlobalAction", "YY.O.registerAndAssociateNamedOutcomeFromTemplate.namedOutcomeTemplateInstance.keywordToValue", Map),
    ("liquidate", "request.Cross.liquidator_to_assets", Map),
    ("liquidate", "request.Cross.liquidator_to_assets[][]", Set),
    ("outcomeDeploy", "operation.registerStandaloneOutcomeFromTemplate.keywordToValue", Map),
    ("outcomeDeploy", "operation.registerTemplateGroup.questionTemplate.keywordToHint", Map),
    ("outcomeDeploy", "operation.registerTemplateGroup.namedOutcomeTemplates[].keywordToHint", Map),
    ("validatorL1UpdateReferenceOracle", "oraclePxs", Map),
    ("validatorL1UpdateReferenceOracle", "externalPerpPxs", Map),
    ("validatorL1Vote", "O.registerAndAssociateNamedOutcomeFromTemplate.namedOutcomeTemplateInstance.keywordToValue", Map),
    ("validatorL1Vote", "O.registerTemplateGroup.questionTemplate.keywordToHint", Map),
    ("validatorL1Vote", "O.registerTemplateGroup.namedOutcomeTemplates[].keywordToHint", Map),
];

/// Put the arrays of one named action in the order of #115. `None` for a
/// repeated map key.
pub(super) fn sorted(action: Vec<u8>) -> Option<Vec<u8>> {
    let mut head = Pack(&action);
    let (Head::Map(_), Head::Text("type"), Head::Text(name)) =
        (head.head()?, head.head()?, head.head()?)
    else {
        return None;
    };
    let multi_sig = name == "multiSig";
    if !multi_sig && !SORTED.iter().any(|(n, _, _)| *n == name) {
        return Some(action);
    }
    let mut out = Vec::with_capacity(action.len());
    copy(
        &mut Pack(&action),
        name,
        &mut String::new(),
        DEPTH,
        &mut out,
    )?;
    Some(out)
}

/// Copy one value to `out` with its sorted arrays in order.
fn copy(
    pack: &mut Pack,
    name: &str,
    path: &mut String,
    depth: usize,
    out: &mut Vec<u8>,
) -> Option<()> {
    let start = pack.0;
    let depth = depth.checked_sub(1)?;
    let len = path.len();
    let head = pack.head()?;
    let raw = &start[..start.len() - pack.0.len()];
    match head {
        Head::Array(count) => {
            let kind = SORTED.iter().find(|(n, p, _)| *n == name && p == path);
            path.push_str("[]");
            let mut items = Vec::new();
            for _ in 0..count {
                let mut item = Vec::new();
                copy(pack, name, path, depth, &mut item)?;
                items.push(item);
            }
            path.truncate(len);
            if let Some(&(_, _, kind)) = kind {
                sort(&mut items, kind)?;
                array_head(items.len(), out)?;
            } else {
                out.extend(raw);
            }
            out.extend(items.concat());
        }
        Head::Map(count) => {
            out.extend(raw);
            for _ in 0..count {
                let key = pack.0;
                let Head::Text(field) = pack.head()? else {
                    return None;
                };
                out.extend(&key[..key.len() - pack.0.len()]);
                if len != 0 {
                    path.push('.');
                }
                path.push_str(field);
                if name == "multiSig" && path == "payload.action" {
                    let action = pack.0;
                    pack.skip(DEPTH)?;
                    out.extend(sorted(action[..action.len() - pack.0.len()].to_vec())?);
                } else {
                    copy(pack, name, path, depth, out)?;
                }
                path.truncate(len);
            }
        }
        _ => out.extend(raw),
    }
    Some(())
}

fn sort(items: &mut Vec<Vec<u8>>, kind: Kind) -> Option<()> {
    // Read each key once, so that a value of another shape is refused here.
    let mut keyed = Vec::with_capacity(items.len());
    for item in items.drain(..) {
        keyed.push((key(&item, kind)?, item));
    }
    keyed.sort_by(|a, b| a.0.cmp(&b.0));
    let count = keyed.len();
    keyed.dedup_by(|a, b| a.0 == b.0);
    if kind == Map && keyed.len() != count {
        return None;
    }
    items.extend(keyed.into_iter().map(|(_, item)| item));
    Some(())
}

/// Numbers sort by value, text and binary by their bytes.
fn key(item: &[u8], kind: Kind) -> Option<(u64, Vec<u8>)> {
    let mut pack = Pack(item);
    if kind == Map && !matches!(pack.head()?, Head::Array(2)) {
        return None;
    }
    Some(match pack.head()? {
        Head::Uint(n) => (n, Vec::new()),
        Head::Text(text) if kind == Profiles => {
            let (power, rest) = text.split_once('-')?;
            (power.parse().ok()?, rest.into())
        }
        Head::Text(text) => (0, text.into()),
        Head::Bytes(bytes) => (0, bytes.into()),
        _ => return None,
    })
}

fn array_head(count: usize, out: &mut Vec<u8>) -> Option<()> {
    match count {
        0..=15 => out.push(0x90 | count as u8),
        16..=0xffff => {
            out.push(0xdc);
            out.extend((count as u16).to_be_bytes());
        }
        _ => {
            out.push(0xdd);
            out.extend(u32::try_from(count).ok()?.to_be_bytes());
        }
    }
    Some(())
}
