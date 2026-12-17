use node115_assets::qtys::RecordingOverflowSink;
use node115_fees::{
    spot_books::Book, spot_index::SpotIndex, spot_routes::SpotRoutes, vlm::VolumeMap,
};

#[test]
fn paired_bridge_in_balance() {
    let mut pairs = [[0; 32]; 3];
    pairs[0][0] = 1;
    pairs[0][8] = 2;
    pairs[1][0] = 2;
    pairs[2][0] = 3;
    let mut tokens = [[0; 344]; 4];
    tokens[2][73] = 1;
    let routes = SpotRoutes {
        first: &[],
        second: &[],
        records: &[],
        pairs: &pairs,
        metadata: &tokens,
        lists: &[&[], &[0], &[1], &[2]],
    };
    let books = [
        Book {
            keys: [-100, 300],
            stored: 200,
        },
        Book {
            keys: [0, 0],
            stored: 10,
        },
        Book {
            keys: [-99_999_950, 99_999_850],
            stored: 99_999_900,
        },
    ];
    let idx = [SpotIndex {
        controls: &[],
        buckets: &[],
        seeds: [0; 2],
    }; 3];
    let mut header = [0; 72];
    header[16] = 1;
    let mut rows = [[0; 112]];
    rows[0][7] = 128;
    rows[0][8] = 1;
    rows[0][24] = 2;
    let map = VolumeMap {
        header: &header,
        rows: &rows,
        index_storage: &[],
    };
    let balance = |enabled| {
        map.spot_base(
            &[0; 20],
            |_| panic!(),
            |_, _| &[(0, 299), (1, 199)],
            |k, v| {
                routes
                    .book_value(
                        &idx,
                        &books,
                        |t| (enabled && t == 1).then_some([1, 3]),
                        k,
                        v,
                    )
                    .unwrap()
            },
            |_| panic!(),
            &mut RecordingOverflowSink::default(),
        )
    };
    // Paired samples sort to 50,50,100,150,150,200.
    assert_eq!(balance(true), 2 + 248);
    assert_eq!(balance(false), 2 + 398);
    let ambiguous = SpotRoutes {
        lists: &[&[], &[0], &[1], &[2, 2]],
        ..routes
    };
    assert_eq!(ambiguous.book_price(0, &books, |_| Some([1, 3])), 200);
}
