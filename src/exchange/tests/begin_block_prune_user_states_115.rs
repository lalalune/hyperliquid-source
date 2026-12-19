//! The step `prune_book_empty_user_states` of node #115's begin_block
//! 0x54a9c70 (0x54abc85..0x54ac215), run from the entry by
//! `research/work-items/RE-008-node115-begin-block-prune-user-states/verify.py`
//! with the target's own per-book visits 0x5942dc0 / 0x5943f40 and filters
//! 0x4de1240 / 0x4de3340. Each vector gives the bucket (period, last), the
//! perp book rows and the spot books (form, users with their r/b/u words,
//! slab slots, slab length), then the outcome, the bucket after, whether the
//! step timer ran, and every book's form and users after.
use exchange::begin_block::{
    prune_book_empty_user_states, Bucket, PruneBook, PruneUser, UserStatesForm,
};
use exchange::clock::ExchangeTime;
use std::num::NonZeroU64;

const VECTORS: &str = include_str!("data/begin_block_prune_user_states_115.tsv");

fn hex(text: &str) -> u64 {
    u64::from_str_radix(text, 16).unwrap()
}

/// The script's 20-byte user for a tag (tags sort like the users).
fn user(tag: u64) -> [u8; 20] {
    let mut out = [0xa0 + (tag & 7) as u8; 20];
    out[..2].copy_from_slice(&(tag as u16).to_be_bytes());
    out[19] = tag as u8;
    out
}

fn tag(user: &[u8; 20]) -> u64 {
    u64::from(u16::from_be_bytes([user[0], user[1]]))
}

fn items(field: &str, sep: char) -> Vec<&str> {
    if field == "-" {
        vec![]
    } else {
        field.split(sep).collect()
    }
}

/// `FORM USERS SLAB LEN`, e.g. `t 1.2[3,3,0,0] 0:7.2:1 2` or `r5/9 ...`.
/// A user is `tag` or `tag[r_len,r_cap,b_len,u_len]`.
fn book(text: &str) -> PruneBook {
    let f: Vec<&str> = text.split(' ').collect();
    let form = if f[0] == "t" {
        UserStatesForm::Tree
    } else {
        UserStatesForm::Ring
    };
    let users = items(f[1], '.')
        .into_iter()
        .map(|u| match u.split_once('[') {
            None => PruneUser {
                user: user(hex(u)),
                b_len: 0,
                u_len: 0,
            },
            Some((t, words)) => {
                let w: Vec<u64> = words.trim_end_matches(']').split(',').map(hex).collect();
                PruneUser {
                    user: user(hex(t)),
                    b_len: w[2],
                    u_len: w[3],
                }
            }
        })
        .collect();
    let slab = items(f[2], '.')
        .into_iter()
        .map(|s| {
            let (state, t) = s.split_once(':').unwrap();
            (hex(state), user(hex(t)))
        })
        .collect();
    PruneBook {
        form,
        users,
        slab,
        slab_len: f[3].parse().unwrap(),
    }
}

fn books(field: &str) -> Vec<PruneBook> {
    items(field, ';').into_iter().map(book).collect()
}

fn after(book: &PruneBook) -> String {
    let form = match book.form {
        UserStatesForm::Tree => "t",
        UserStatesForm::Ring => "r",
    };
    let users: Vec<String> = book
        .users
        .iter()
        .map(|u| format!("{:x}", tag(&u.user)))
        .collect();
    format!(
        "{form}:{}",
        if users.is_empty() {
            "-".into()
        } else {
            users.join(".")
        }
    )
}

/// The model's columns 5.. for one vector line, after `edit` changes the
/// parsed books (identity for the real comparison).
fn model(line: &str, edit: &dyn Fn(&mut PruneBook)) -> String {
    let f: Vec<&str> = line.split('\t').collect();
    // the world's exchange time: 2024-01-01 00:00:25
    let ms = ExchangeTime::from_words([0xfd0016, 25, 0])
        .unwrap()
        .unix_millis();
    let mut bucket = Bucket {
        interval_ms: NonZeroU64::new(hex(f[1])).unwrap(),
        last_bucket: hex(f[2]),
    };
    let mut rows: Vec<Vec<PruneBook>> = items(f[3], '|').into_iter().map(books).collect();
    let mut spot = books(f[4]);
    rows.iter_mut()
        .flatten()
        .chain(spot.iter_mut())
        .for_each(|b| edit(b));
    let entered = prune_book_empty_user_states(&mut bucket, ms, &mut rows, &mut spot);
    let out: Vec<String> = rows
        .iter()
        .flatten()
        .chain(spot.iter())
        .map(after)
        .collect();
    format!(
        "done\t{:x}\t{}\t{}",
        bucket.last_bucket,
        u8::from(entered),
        if out.is_empty() {
            "-".into()
        } else {
            out.join(",")
        }
    )
}

fn expected(line: &str) -> String {
    line.split('\t').skip(5).collect::<Vec<_>>().join("\t")
}

#[test]
fn prune_step_matches_node115() {
    let lines: Vec<&str> = VECTORS.lines().collect();
    assert_eq!(lines.len(), 37);
    let mut entered = 0;
    for line in &lines {
        assert_eq!(model(line, &|_| {}), expected(line), "{line}");
        entered += usize::from(expected(line).split('\t').nth(2) == Some("1"));
    }
    assert_eq!(entered, 33);
}

/// Each wrong reading of the books must disagree with the target on some line.
#[test]
fn wrong_rules_are_rejected() {
    let lines: Vec<&str> = VECTORS.lines().collect();
    let wrong: Vec<(&str, Box<dyn Fn(&mut PruneBook)>)> = vec![
        (
            "slab length ignored",
            Box::new(|b: &mut PruneBook| b.slab_len = b.slab.len()),
        ),
        (
            "vacant slots hold",
            Box::new(|b: &mut PruneBook| b.slab.iter_mut().for_each(|s| s.0 &= !0xff)),
        ),
        (
            "state compared as 64 bits",
            Box::new(|b: &mut PruneBook| {
                b.slab.iter_mut().for_each(|s| {
                    if s.0 >> 32 != 0 {
                        s.0 = 0
                    }
                })
            }),
        ),
        (
            "b ignored",
            Box::new(|b: &mut PruneBook| b.users.iter_mut().for_each(|u| u.b_len = 0)),
        ),
        (
            "u ignored",
            Box::new(|b: &mut PruneBook| b.users.iter_mut().for_each(|u| u.u_len = 0)),
        ),
        (
            "no demotion",
            Box::new(|b: &mut PruneBook| b.form = UserStatesForm::Ring),
        ),
    ];
    for (name, edit) in &wrong {
        assert!(
            lines.iter().any(|l| model(l, edit.as_ref()) != expected(l)),
            "{name} is not rejected"
        );
    }
}
