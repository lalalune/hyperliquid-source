#![no_std]
//! Resolved position views for #115. Group tables and mark arrays are
//! borrowed from one stable snapshot. The tag-zero lookup must return.
use core::num::NonZeroI64;

pub type MarkRow = [u8; 96];

pub enum View<'a> {
    Direct(&'a [MarkRow]),
    Grouped {
        groups: &'a [&'a [MarkRow]],
        // Word returned through RAX at 0x2c8002b, used only for tag zero.
        tag_zero_word: i64,
    },
}

#[derive(Debug, PartialEq)]
pub struct Selected {
    pub size: NonZeroI64,
    pub mark: u64,
    pub group: u64,
    pub index: usize,
    pub tag: u32,
    /// None bypasses the candidate call. Some(0) still calls it.
    pub scan_word: Option<i64>,
}

#[derive(Debug, PartialEq)]
pub enum Exit {
    EmptyResponse,
    GroupBounds,
    MarkBounds,
}

/// Stop before the mark sign check. EmptyResponse writes only tag 2.
pub fn select(view: View<'_>, asset: u64, size: i64, tag: u32) -> Result<Selected, Exit> {
    let size = NonZeroI64::new(size).ok_or(Exit::EmptyResponse)?;
    let group = asset / 10_000;
    let index = (asset % 10_000) as usize;
    let (marks, scan_word) = match view {
        View::Direct(rows) => (rows, None),
        View::Grouped {
            groups,
            tag_zero_word,
        } => {
            let rows = *groups.get(group as usize).ok_or(Exit::GroupBounds)?;
            (rows, Some(if tag == 0 { tag_zero_word } else { 0 }))
        }
    };
    let row = marks.get(index).ok_or(Exit::MarkBounds)?;
    let mark = u64::from_le_bytes(row[32..40].try_into().unwrap());
    Ok(Selected {
        size,
        mark,
        group,
        index,
        tag,
        scan_word,
    })
}
