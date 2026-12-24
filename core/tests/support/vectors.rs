// A shared vector's payment as a payer presents it. Shared through `#[path]`.

/// The payment of `case` as Atomic BEEF (BRC-95): the prefix `01 01 01 01`,
/// the case's own `transaction.txid` with its 32 bytes reversed, then its
/// `transaction.beef_hex` unchanged.
pub fn presented(case: &serde_json::Value) -> Vec<u8> {
    let bytes = |key: &str| {
        let text = case["transaction"][key].as_str().expect("a hex string");
        hex::decode(text).expect("hex")
    };
    let mut subject = bytes("txid");
    assert_eq!(subject.len(), 32, "a txid is 32 bytes");
    subject.reverse();
    [vec![1; 4], subject, bytes("beef_hex")].concat()
}
