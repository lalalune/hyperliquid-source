include!("../RE-001-node115-abci-leaf-forwarders/forward.rs");
forward!(chrono::NaiveDate, date);
forward!(f64, real);
forward!([[u8; 32]; 2], pair);
forward!(leaves::Words, words);
forward!(leaves::Label, label);

pub struct Done;

impl Leaf for Done {
    fn visit(&self, _: &mut Node) -> u8 {
        4
    }

    fn fresh(&self) -> Root {
        leaf()
    }
}

#[inline(never)]
pub fn done(x: &Done) -> &dyn Leaf {
    x
}
