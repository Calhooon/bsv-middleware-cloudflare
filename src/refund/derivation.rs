//! The derivation a refund pays the client under, made by a stated rule.
//!
//! [`refund_derivation`] is the derivation prefix and suffix of the refund of
//! a payment output, computed from the outpoint alone. Anyone who holds the
//! outpoint (the door, the client, another implementation) computes the same
//! two strings, so the refund's receipt can be rebuilt from the payment.
//!
//! For the older path, which has no outpoint, the door chooses the
//! derivation itself ([`super::issue_refund_with_derivation`]); this module
//! checks it and makes the label its action carries.

use super::PaymentOutpoint;
use bsv_sdk::primitives::{from_base64, sha256, to_base64};

/// The most bytes each half of a chosen derivation decodes to: the label
/// that carries both in hex stays within 300 bytes.
const MAX_DERIVATION_BYTES: usize = 64;

/// The text hashed ahead of the outpoint for the derivation prefix.
const PREFIX_TAG: &str = "bsv-middleware refund v1 prefix ";

/// The text hashed ahead of the outpoint for the derivation suffix.
const SUFFIX_TAG: &str = "bsv-middleware refund v1 suffix ";

/// The derivation prefix and suffix of the refund of `payment`, by the rule:
///
/// - prefix = standard base64 (padded) of SHA-256 over the ASCII bytes
///   `bsv-middleware refund v1 prefix ` followed by the outpoint written
///   `<txid in lowercase hex>.<vout in decimal>`;
/// - suffix = the same with `bsv-middleware refund v1 suffix `.
///
/// The txid's letter case does not matter: it is lowered first. Each half
/// is 44 characters of base64 (32 bytes), so the BRC-29 key id
/// `"<prefix> <suffix>"` is 89 characters long and never equals a fixed key
/// id such as BRC-197's `brc197 authority`.
///
/// [`super::issue_refund_from_payment`] pays every refund it makes, full or
/// partial, under this derivation, and [`super::recover_refund`] finds the
/// refund by it.
///
/// # Why nothing in it is secret
///
/// The refund pays the client's BRC-29 child key for (the server as sender,
/// this prefix, this suffix). Its public key is computed by ECDH between the
/// server's private key and the client's public key, or between the
/// client's private key and the server's public key; its private key needs
/// the client's private key. Someone who knows the rule, the outpoint and
/// both identity keys can derive neither the key nor its address, so cannot
/// link the output to the payment or spend it. A refund's prefix is
/// therefore not a nonce: it is the same for every refund of one payment
/// output, which only one transaction can spend.
///
/// # Known answers
///
/// | outpoint | prefix | suffix |
/// |---|---|---|
/// | `4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b.0` | `nVkpn/aHpzJF1U+S/v9+o2+1MbhjlrpFB+lYVpi3uw4=` | `vwXWbCA7/yH7bblrWFmeUmYcp12JwI0n+0DeQ7zGRFM=` |
/// | `00000000000000000000000000000000000000000000000000000000000000ff.4294967295` | `vRFVdHDhuMGTN1X6V3I0ZqgxZunIS/xnF8CsR0TyLe4=` | `2fE1F2KYCC8LL70cEmw0pLncdozW88jjId0tnN0NFnU=` |
///
/// ```
/// use bsv_middleware_cloudflare::refund::{refund_derivation, PaymentOutpoint};
///
/// let payment = PaymentOutpoint {
///     txid: "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b".into(),
///     vout: 0,
/// };
/// let (prefix, suffix) = refund_derivation(&payment);
/// assert_eq!(prefix, "nVkpn/aHpzJF1U+S/v9+o2+1MbhjlrpFB+lYVpi3uw4=");
/// assert_eq!(suffix, "vwXWbCA7/yH7bblrWFmeUmYcp12JwI0n+0DeQ7zGRFM=");
/// ```
pub fn refund_derivation(payment: &PaymentOutpoint) -> (String, String) {
    let outpoint = payment.outpoint();
    let half = |tag: &str| to_base64(&sha256(format!("{tag}{outpoint}").as_bytes()));
    (half(PREFIX_TAG), half(SUFFIX_TAG))
}

/// The derivation's halves checked (each standard base64, as written back,
/// of 1 to 64 bytes), and the label of the older path's refund action:
/// `refund derivation <prefix in lowercase hex> <suffix in lowercase hex>`,
/// at most 275 bytes, unchanged by a server that lowers labels.
pub(super) fn derivation_label(prefix: &str, suffix: &str) -> Result<String, String> {
    let half = |name: &str, value: &str| -> Result<String, String> {
        let bytes = from_base64(value)
            .ok()
            .filter(|b| to_base64(b) == value)
            .ok_or_else(|| format!("the derivation {name} is not standard base64"))?;
        if bytes.is_empty() || bytes.len() > MAX_DERIVATION_BYTES {
            return Err(format!(
                "the derivation {name} is {} bytes, not 1 to {MAX_DERIVATION_BYTES}",
                bytes.len()
            ));
        }
        Ok(hex::encode(bytes))
    };
    Ok(format!(
        "refund derivation {} {}",
        half("prefix", prefix)?,
        half("suffix", suffix)?
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outpoint(txid: &str, vout: u32) -> PaymentOutpoint {
        PaymentOutpoint {
            txid: txid.to_string(),
            vout,
        }
    }

    /// The two known answers, as the docs state them.
    #[test]
    fn the_known_answers() {
        const FIRST_TXID: &str = "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b";
        const SECOND_TXID: &str =
            "00000000000000000000000000000000000000000000000000000000000000ff";
        let vectors = [
            (
                FIRST_TXID,
                0,
                "nVkpn/aHpzJF1U+S/v9+o2+1MbhjlrpFB+lYVpi3uw4=",
                "vwXWbCA7/yH7bblrWFmeUmYcp12JwI0n+0DeQ7zGRFM=",
            ),
            (
                SECOND_TXID,
                u32::MAX,
                "vRFVdHDhuMGTN1X6V3I0ZqgxZunIS/xnF8CsR0TyLe4=",
                "2fE1F2KYCC8LL70cEmw0pLncdozW88jjId0tnN0NFnU=",
            ),
        ];
        for (txid, vout, prefix, suffix) in vectors {
            let got = refund_derivation(&outpoint(txid, vout));
            assert_eq!(
                got,
                (prefix.to_string(), suffix.to_string()),
                "{txid}.{vout}"
            );
        }
    }

    #[test]
    fn the_rule_is_deterministic_and_ignores_the_txids_case() {
        let lower = outpoint(&"ab".repeat(32), 3);
        let upper = outpoint(&"AB".repeat(32), 3);
        let mixed = outpoint(&"aB".repeat(32), 3);
        assert_eq!(refund_derivation(&lower), refund_derivation(&lower));
        assert_eq!(refund_derivation(&lower), refund_derivation(&upper));
        assert_eq!(refund_derivation(&lower), refund_derivation(&mixed));
        assert_ne!(
            refund_derivation(&lower),
            refund_derivation(&outpoint(&"ab".repeat(32), 4))
        );
        let (prefix, suffix) = refund_derivation(&lower);
        assert_ne!(prefix, suffix);
    }

    /// Each half is standard, padded base64 of 32 bytes, as written back.
    #[test]
    fn each_half_is_valid_base64() {
        for vout in [0, 1, 7, u32::MAX] {
            let (prefix, suffix) = refund_derivation(&outpoint(&"cd".repeat(32), vout));
            for half in [prefix, suffix] {
                let bytes = from_base64(&half).unwrap();
                assert_eq!(bytes.len(), 32);
                assert_eq!(to_base64(&bytes), half);
                assert_eq!(half.len(), 44);
                assert!(half.ends_with('='));
                assert!(!half.contains('-') && !half.contains('_'));
            }
        }
    }

    /// The BRC-29 key id the derivation forms is never BRC-197's fixed one.
    #[test]
    fn the_key_id_is_never_brc197s() {
        for vout in 0..64 {
            let (prefix, suffix) = refund_derivation(&outpoint(&"ef".repeat(32), vout));
            let key_id = bsv_middleware_core::brc29::brc29_key_id(&prefix, &suffix);
            assert_ne!(key_id, "brc197 authority");
            assert_eq!(key_id.len(), 89);
        }
    }

    #[test]
    fn a_chosen_derivation_is_checked_and_labelled_in_hex() {
        let prefix = to_base64(&[0xAB; 32]);
        let suffix = to_base64(&[0x01, 0x02, 0x03]);
        let label = derivation_label(&prefix, &suffix).unwrap();
        assert_eq!(
            label,
            format!("refund derivation {} 010203", "ab".repeat(32))
        );
        assert_eq!(label, label.to_lowercase());
        assert_eq!(label, label.trim());

        let longest = to_base64(&[0xFF; 64]);
        let label = derivation_label(&longest, &longest).unwrap();
        assert_eq!(label.len(), 275);
        assert!(label.len() <= 300);

        for (p, s) in [
            ("", suffix.as_str()),
            (prefix.as_str(), ""),
            ("not base64!", suffix.as_str()),
            // URL-safe and unpadded forms are not the standard form.
            ("_w==", suffix.as_str()),
            ("Zm8", suffix.as_str()),
            (prefix.as_str(), " AQID"),
            (&to_base64(&[0u8; 65]), suffix.as_str()),
        ] {
            assert!(derivation_label(p, s).is_err(), "{p:?} {s:?}");
        }
    }
}
