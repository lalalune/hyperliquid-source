// Ordered insertion requests, independent of map ordering and duplicate policy.
#[derive(Debug)]
pub enum Activation {
    Block(u64),
    Ttd {
        activation: u64,
        difficulty: [u64; 4],
    },
    Timestamp(u64),
}

pub fn populate(mut insert: impl FnMut(&'static str, Activation)) {
    for name in [
        "Frontier",
        "Dao",
        "Homestead",
        "Tangerine",
        "SpuriousDragon",
        "Byzantium",
        "Constantinople",
        "Petersburg",
        "Istanbul",
        "MuirGlacier",
        "Berlin",
        "London",
        "ArrowGlacier",
        "GrayGlacier",
    ] {
        insert(name, Activation::Block(0));
    }
    insert(
        "Paris",
        Activation::Ttd {
            activation: 0,
            difficulty: [0; 4],
        },
    );
    for name in ["Shanghai", "Cancun"] {
        insert(name, Activation::Timestamp(0));
    }
}

fn main() {
    populate(|name, condition| {
        print!("{name}");
        match condition {
            Activation::Block(n) => print!(" 2 {n}"),
            Activation::Timestamp(t) => print!(" 4 {t}"),
            Activation::Ttd {
                activation,
                difficulty,
            } => {
                print!(" 0 {activation}");
                for limb in difficulty {
                    print!(" {limb}");
                }
            }
        }
        println!();
    });
}
