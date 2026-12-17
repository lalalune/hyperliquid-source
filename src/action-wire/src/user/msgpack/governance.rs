//! Tagged governance actions. Inline keys and enum labels bypass the
//! fallible string helper, even when their wire encoding is a fixstr.
use super::{ContainerMode, LengthOverflow, UserSignedAction, Writer};
use crate::user::{Field, UserAction};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GovernanceValue<'a> {
    Text(&'a str),
    Unsigned(u64),
}

impl GovernanceValue<'_> {
    /// Append one helper argument using the ordinary MessagePack writer.
    pub fn append(self, bytes: &mut Vec<u8>) -> Result<(), LengthOverflow> {
        // Scalar encoding is independent of container mode.
        let mut out = Writer {
            bytes: std::mem::take(bytes),
            mode: ContainerMode::Array,
        };
        let result = match self {
            Self::Text(s) => out.string(s),
            Self::Unsigned(n) => {
                out.uint(n);
                Ok(())
            }
        };
        *bytes = out.bytes;
        result
    }
}

/// A signed action with a traced governance serializer.
pub struct GovernanceBody<'a>(UserSignedAction<'a>);

impl<'a> UserSignedAction<'a> {
    pub fn governance(&self) -> Option<GovernanceBody<'a>> {
        match self.action {
            UserAction::GovPropose { .. } | UserAction::GovVote { .. } => {
                Some(GovernanceBody(*self))
            }
            _ => None,
        }
    }
}

impl GovernanceBody<'_> {
    /// Delegate calls to #115 0x25e8bf0 and 0x25e9f10, including calls
    /// inside the chain ID and nonce helpers. Each successful callback
    /// must append one value. The first error leaves prior writes intact.
    pub fn try_append<E>(
        &self,
        out: &mut Vec<u8>,
        mode: ContainerMode,
        mut write: impl FnMut(&mut Vec<u8>, GovernanceValue<'_>) -> Result<(), E>,
    ) -> Result<(), E> {
        use GovernanceValue::{Text, Unsigned};
        let named = mode == ContainerMode::Map;
        let fields = self.0.action.fields();
        out.push((if named { 0x80 } else { 0x90 }) | (3 + fields.len() as u8));
        if named {
            write(out, Text("type"))?;
        }
        write(out, Text(self.0.action.variant().wire_name))?;
        if named {
            inline(out, "signatureChainId");
        }
        let id = self.0.signature_chain_id_le;
        if id == [0; 32] {
            inline(out, "0x0");
        } else {
            write(out, Text(&super::uint_hex(id)))?;
        }
        if named {
            inline(out, "hyperliquidChain");
        }
        inline(out, self.0.chain.label());
        for (key, field) in fields {
            if named {
                if matches!(key, "title" | "category" | "id") {
                    inline(out, key);
                } else {
                    write(out, Text(key))?;
                }
            }
            match field {
                Field::Text(s) => write(out, Text(s))?,
                Field::Category(c) => inline(out, c.label()),
                Field::Id(id) => {
                    let hex = super::prefixed_hex(&id).expect("fixed 32-byte proposal ID");
                    write(out, Text(&hex))?;
                }
                Field::Vote(choice) => write(out, Text(choice.label()))?,
                Field::Uint64(n) => write(out, Unsigned(n))?,
                _ => unreachable!("governance payload field"),
            }
        }
        Ok(())
    }
}

fn inline(out: &mut Vec<u8>, label: &'static str) {
    assert!(label.len() < 32);
    out.push(0xa0 | label.len() as u8);
    out.extend_from_slice(label.as_bytes());
}

impl<'a> UserSignedAction<'a> {
    /// Read the two governance arms of the native #115 Action at 0x2bcbbf0.
    /// The resolver maps a target address and byte count to borrowed UTF-8.
    /// Only initialized string bytes are needed. Unsupported tags, malformed
    /// records and unresolved nonempty strings return None.
    pub fn from_governance_record(
        record: &[u8],
        mut resolve: impl FnMut(u64, usize) -> Option<&'a str>,
    ) -> Option<Self> {
        use crate::eip712::{ChainSelector, ProposalCategory, VoteChoice};
        use crate::variants::tag_to_index;

        fn word(bytes: &[u8]) -> Option<u64> {
            Some(u64::from_le_bytes(bytes.get(..8)?.try_into().ok()?))
        }

        let index = tag_to_index(word(record)?)?;
        let payload = record.get(8..)?;
        let (chain_id, chain, action) = match index {
            49 => {
                let p = payload.get(..90)?;
                let category = *[
                    ProposalCategory::Accelerated,
                    ProposalCategory::Constitutional,
                    ProposalCategory::Ecosystem,
                    ProposalCategory::Electoral,
                ]
                .get(p[89] as usize)?;
                let mut text = |s: &[u8]| {
                    let len = usize::try_from(word(&s[16..])?).ok()?;
                    if len == 0 {
                        return Some("");
                    }
                    let ptr = word(&s[8..])?;
                    ptr.checked_add(len as u64)?;
                    resolve(ptr, len).filter(|s| s.len() == len)
                };
                (
                    &p[48..80],
                    ChainSelector::from_byte(p[88])?,
                    UserAction::GovPropose {
                        title: text(&p[..24])?,
                        description: text(&p[24..48])?,
                        category,
                        nonce: word(&p[80..])?,
                    },
                )
            }
            50 => {
                let p = payload.get(..74)?;
                let choice =
                    *[VoteChoice::Yes, VoteChoice::No, VoteChoice::Abstain].get(p[73] as usize)?;
                (
                    &p[..32],
                    ChainSelector::from_byte(p[72])?,
                    UserAction::GovVote {
                        id: p[32..64].try_into().ok()?,
                        choice,
                        nonce: word(&p[64..])?,
                    },
                )
            }
            _ => return None,
        };
        Some(Self {
            signature_chain_id_le: chain_id.try_into().ok()?,
            chain,
            action,
        })
    }
}
