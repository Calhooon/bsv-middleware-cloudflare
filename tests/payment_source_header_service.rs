//! `verify_brc29_payment_source_with_header_service`: the byte source's
//! check through a header service the host passes.
use bsv_middleware_cloudflare::core::conformance::payment as kit;
use bsv_middleware_cloudflare::core::{SliceSource, VerifiedPayment};
use bsv_middleware_cloudflare::{
    verify_brc29_payment_source_with_header_service, PaymentVerifyError,
};

/// A good payment, its coin proven at 900,000.
fn payment() -> kit::Built {
    kit::build(
        &[kit::Tx::proven(900_000)],
        0,
        &kit::Spend::plain(&kit::ANY_ERA),
    )
}

/// The entry's answer on `bytes`, read at most `limit` bytes.
async fn check(
    bytes: &[u8],
    service: Option<&kit::CaseHeaders>,
    limit: Option<usize>,
) -> Result<VerifiedPayment, PaymentVerifyError> {
    verify_brc29_payment_source_with_header_service(
        kit::SERVER_KEY,
        &kit::sender(),
        kit::PREFIX,
        kit::SUFFIX,
        &mut SliceSource::new(bytes),
        0,
        kit::PRICE,
        service,
        None,
        None,
        limit,
    )
    .await
}

#[tokio::test]
async fn a_payment_is_judged_through_the_service_the_host_passes() {
    let built = payment();
    let case = built.case("good", Some(kit::NOW));
    let verified = check(&built.bytes, Some(&case.headers()), None)
        .await
        .unwrap();
    assert_eq!(verified.satoshis, kit::PRICE);
    let mut id = bsv_sdk::primitives::sha256d(&built.subject);
    id.reverse();
    assert_eq!(verified.txid, hex::encode(id));

    let mut other = case.clone();
    other.roots[0].1 = "00".repeat(32);
    let refused = check(&built.bytes, Some(&other.headers()), None).await;
    assert!(
        matches!(
            refused,
            Err(PaymentVerifyError::RootMismatch {
                height: 900_000,
                ..
            })
        ),
        "{refused:?}"
    );

    let short = check(
        &built.bytes,
        Some(&case.headers()),
        Some(built.bytes.len() - 1),
    )
    .await
    .unwrap_err();
    assert!(short.is_size_decline(), "{short:?}");
}

#[tokio::test]
async fn with_no_service_nothing_is_judged() {
    let answer = check(&payment().bytes, None, None).await;
    assert!(
        matches!(answer, Err(PaymentVerifyError::NoHeaderService)),
        "{answer:?}"
    );
}
