use book::{Book, Row, Side};
use rewards::{event_label, LabelContext, TokenLabel};

#[no_mangle]
pub fn label(key: u64, context: &LabelContext<Book>) -> String {
    event_label(key, context, |b, k| {
        book::side_of(b, k).map(|pair| pair.map(|(id, side)| (id, side == Side::B)))
    })
}

fn main() {
    assert_eq!(std::mem::size_of::<TokenLabel>(), 344);
    assert_eq!(std::mem::offset_of!(LabelContext<Book>, book), 72);
    let mut ctx = LabelContext {
        before_tokens: [0; 3],
        after_tokens: [0; 3],
        tokens: ["ignored", "HYPE", ""]
            .map(|name| TokenLabel {
                before_name: [0; 6],
                name: name.into(),
                after_name: [0; 34],
            })
            .into(),
        book: Book {
            ids: Default::default(),
            ids2: Default::default(),
            rows: Default::default(),
        },
    };
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let mut args = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let (key, id, mode) = (
            args.next().unwrap(),
            args.next().unwrap(),
            args.next().unwrap(),
        );
        ctx.book.ids.clear();
        ctx.book.rows.clear();
        if mode != 2 {
            ctx.book.ids.insert(key, id);
        }
        if mode != 4 {
            ctx.book.rows.insert(
                id,
                Row {
                    wide: 0,
                    f10: 0,
                    f20: [0; 3],
                    f40: [0; 6],
                    px: 0.0,
                    f78: [0; 3],
                    key_a: if mode == 0 || mode == 5 { key } else { 7 },
                    key_b: if mode == 1 || mode == 5 { key } else { 8 },
                },
            );
        }
        println!("{}", label(key, &ctx));
    }
}
