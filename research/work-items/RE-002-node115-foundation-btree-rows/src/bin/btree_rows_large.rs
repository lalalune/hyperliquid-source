//! Building a tree from sorted rows whose values have a large destructor.
//! Two keys share each value, so that the pair destructors call the value destructor instead of holding it.
use btree_row_layouts::*;

fn main() {
    emit!([unique insert] {
        Bytes<20> => Large<6>;
        i64 => Large<6>;
        u8 => Two<Vec<u8>, Large<11>>;
    });
}
