// MIT. Independent value-level reconstruction of the three selector blocks.
// Offsets name observed input fields; this is not the complete native struct.
const ABSENT: u64 = 0x8000_0000_0000_0001;
#[derive(Debug, PartialEq, Eq)]
struct Selection { qc_map_offset: usize, extra_map_offset: Option<usize>, successor: u64 }
fn select(word18: u64, worda8: u64, round50: u64, rounda0: u64) -> Selection {
    let direct = word18 == ABSENT;
    Selection {
        qc_map_offset: if direct {0x20} else if worda8 == ABSENT {0x18} else {0xa8},
        extra_map_offset: if direct {None} else {Some(0x80)},
        successor: (if direct {round50} else {rounda0}).saturating_add(1),
    }
}
#[test]
fn three_selector_paths_and_exact_niche_boundary() {
    // Expected offsets come from original LEA/MOV/CMOV blocks, not a native run.
    for tag in [0, ABSENT-1, ABSENT+1, u64::MAX] {
        assert_eq!(select(ABSENT,tag,7,99),Selection{qc_map_offset:0x20,extra_map_offset:None,successor:8});
        assert_eq!(select(tag,ABSENT,7,99),Selection{qc_map_offset:0x18,extra_map_offset:Some(0x80),successor:100});
        assert_eq!(select(tag,tag,7,99),Selection{qc_map_offset:0xa8,extra_map_offset:Some(0x80),successor:100});
    }
}
#[test]
fn increment_wrap_boundary_and_ignored_round() {
    for (round,want) in [(0,1),(1,2),(u64::MAX-1,u64::MAX),(u64::MAX,u64::MAX)] {
        assert_eq!(select(ABSENT,0,round,123).successor,want);
        assert_eq!(select(0,ABSENT,123,round).successor,want);
        assert_eq!(select(0,0,123,round).successor,want);
    }
    assert_ne!(select(ABSENT-1,0,7,99),select(ABSENT,0,7,99));
    assert_ne!(u64::MAX.wrapping_add(1),select(ABSENT,0,u64::MAX,0).successor);
}
