// A payment's bytes in the form a payment is presented in, for fixtures
// written as a plain BEEF that state no subject (a shared vector states its
// own: `vectors.rs`). Shared through `#[path]`.
use bsv_sdk::transaction::{Beef, ATOMIC_BEEF, BEEF_V1, BEEF_V2};

/// `bytes` as Atomic BEEF (BRC-95): a BEEF written alone (V1 or V2) is given
/// the prefix naming its last entry (zeros where the bytes do not read);
/// anything else is left as it is.
pub fn atomic_naming_last_entry(bytes: &[u8]) -> Vec<u8> {
    let plain = matches!(
        bytes.first_chunk::<4>().map(|v| u32::from_le_bytes(*v)),
        Some(BEEF_V1 | BEEF_V2)
    );
    if !plain {
        return bytes.to_vec();
    }
    let mut named = Beef::from_binary(bytes)
        .ok()
        .and_then(|beef| beef.txs().last().map(|entry| entry.txid().to_string()))
        .map_or_else(|| vec![0; 32], |id| hex::decode(id).expect("display hex"));
    named.reverse();
    let mut atomic = ATOMIC_BEEF.to_le_bytes().to_vec();
    atomic.extend_from_slice(&named);
    atomic.extend_from_slice(bytes);
    atomic
}
