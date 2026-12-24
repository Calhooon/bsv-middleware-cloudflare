//! Every error a door of this crate answers with a code has one body: a JSON
//! object with
//! `"status": "error"`, the answer's `code`, and its text, `description`
//! (`message` for `UNAUTHORIZED` alone, the reference's own). What else a
//! body carries is that answer's own. Each door lists its own errors, with a
//! match that has no wildcard, so an answer added to a door is held here.

use crate::{AuthCloudflareError, PaymentVerifyError, UnverifiableReason};
use serde_json::Value;

/// The body of `code`, answered by `door` with `status`, has the one
/// structure.
fn holds(door: &str, status: u16, code: &str, body: &Value) {
    let case = format!("{door}: {status} {code}: {body}");
    assert!((400..600).contains(&status), "{case}");
    assert!(body.is_object(), "{case}");
    assert_eq!(body["status"], "error", "{case}");
    assert_eq!(body["code"], code, "{case}");
    let (text, other) = match code {
        "UNAUTHORIZED" => ("message", "description"),
        _ => ("description", "message"),
    };
    assert!(
        body[text].as_str().is_some_and(|words| !words.is_empty()),
        "{case}"
    );
    assert!(body.get(other).is_none(), "{case}");
}

#[test]
fn every_error_of_the_auth_door_has_the_one_body() {
    let errors = crate::middleware::auth::every_error();
    assert!(!errors.is_empty());
    for (status, code, body) in errors {
        holds("auth", status, code, &body);
    }
}

#[test]
fn every_error_of_the_payment_door_has_the_one_body() {
    let errors = crate::middleware::payment::every_error();
    assert!(!errors.is_empty());
    for (status, code, body) in errors {
        holds("payment", status, code, &body);
    }
}

#[cfg(feature = "d1-claims")]
#[test]
fn every_error_of_the_prefix_gate_has_the_one_body() {
    let errors = crate::payment_claims::every_error();
    assert!(!errors.is_empty());
    for (status, code, body) in errors {
        holds("prefix gate", status, code, &body);
    }
}

#[test]
fn every_error_of_the_crate_has_the_one_body() {
    use AuthCloudflareError as E;
    let why = || "why".to_string();
    for error in [
        E::Unauthorized,
        E::InvalidAuthentication(why()),
        E::SessionNotFound(why()),
        E::ServerMisconfigured,
        E::PaymentInternal(why()),
        E::PaymentRequired {
            satoshis: 1,
            derivation_prefix: why(),
        },
        E::MalformedPayment(why()),
        E::InvalidDerivationPrefix,
        E::PaymentFailed(why()),
        E::InvalidPayment(why()),
        E::KvError(why()),
        E::SdkError(why()),
        E::TransportError(why()),
        E::ConfigError(why()),
        E::SerializationError(why()),
    ] {
        match &error {
            E::Unauthorized
            | E::InvalidAuthentication(_)
            | E::SessionNotFound(_)
            | E::ServerMisconfigured
            | E::PaymentInternal(_)
            | E::PaymentRequired { .. }
            | E::MalformedPayment(_)
            | E::InvalidDerivationPrefix
            | E::PaymentFailed(_)
            | E::InvalidPayment(_)
            | E::KvError(_)
            | E::SdkError(_)
            | E::TransportError(_)
            | E::ConfigError(_)
            | E::SerializationError(_) => {}
        }
        let body = serde_json::from_str(&error.to_json()).unwrap();
        holds("crate", error.status_code(), error.error_code(), &body);
    }
}

/// The bodies the payment check gives a host for its own answer.
#[test]
fn every_body_of_the_payment_check_has_the_one_body() {
    let txid = || "ab".repeat(32);
    let bodies = |error: &PaymentVerifyError| {
        [
            error.memory_decline_body(),
            error.size_decline_body(),
            error.node_answer_body(),
            error.subject_not_last_body(),
        ]
    };
    for reason in [
        UnverifiableReason::MemoryNotJudged {
            offset: 1,
            txid: txid(),
            input: Some(0),
            resource: "Stack".into(),
            budget: 1,
            attempted: 2,
        },
        UnverifiableReason::SizeNotJudged {
            size: Some(2),
            budget: 1,
        },
        UnverifiableReason::SizeNotJudged {
            size: None,
            budget: 1,
        },
        UnverifiableReason::WorkNotJudged {
            offset: 1,
            txid: txid(),
            input: None,
            cause: "why".into(),
        },
        UnverifiableReason::SpendRefused {
            offset: 1,
            txid: txid(),
            input: Some(0),
            why: "why".into(),
        },
        UnverifiableReason::SubjectNotLast {
            last: txid(),
            spent_by: txid(),
        },
    ] {
        let error = PaymentVerifyError::Unverifiable { reason };
        let (status, code) = error.response_class();
        let given: Vec<Value> = bodies(&error).into_iter().flatten().collect();
        assert!(!given.is_empty(), "{error}");
        for body in given {
            holds("payment check", status, code, &body);
        }
    }
}
