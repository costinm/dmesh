use dmesh_discovery::discovery_nodes::*;
#[test]
fn original_record_and_optional_provenance_roundtrip_without_allocating() {
    let mut row = Observation::new(b"original signed envelope", "nan");
    row.peer = Some([2; 6]);
    row.rssi_dbm = Some(-43);
    row.last_seen_ms = Some(1234);
    row.origin = Origin::Crawled;
    row.via = Some(&[7; 8]);
    row.retained = true;
    row.age_ms = Some(42);
    let mut out = [0; 256];
    let n = row.encode(&mut out).unwrap();
    assert_eq!(Observation::decode(&out[..n]), Some(row));
    assert!(row.encode(&mut [0; 8]).is_none());
}
#[test]
fn request_duration_is_explicit_and_validated() {
    use fval::wire::op;
    assert_eq!(Options::decode(Some(&[op::TAGGED, op::BREAK])), Some(Options::default()));
    assert_eq!(
        Options::decode(Some(&[op::TAGGED, 1, 0, 2, op::FALSE, 3, op::FALSE, op::BREAK])),
        Some(Options {
            duration_ms: 0,
            retained: false,
            active: false
        })
    );
    assert!(Options::decode(Some(&[op::TAGGED, 1, 0xe2, 0xe1, 0x93, 0x04, 0x00, op::BREAK])).is_none());
    assert!(Options::decode(Some(&[op::TAGGED, 1, 1, 1, 2, op::BREAK])).is_none());
}
