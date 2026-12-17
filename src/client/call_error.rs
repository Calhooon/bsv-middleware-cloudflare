//! A storage call's failure, typed: the server's answer told from no answer.

use serde_json::Value;

use crate::error::AuthCloudflareError;

/// How a call to the wallet storage server failed.
///
/// - [`Answered`](Self::Answered): the storage server answered THIS call
///   with a JSON-RPC error object, and the client verified that it did. A
///   reply is the server's answer only when it is all of: HTTP 200 (the
///   status the wallet storage server signs its JSON-RPC answers with; an
///   answer too large for its response bound comes signed as 413 and is
///   `NoAnswer`); a JSON-RPC 2.0 response whose `id` is this call's,
///   carrying an `error` object and no `result`; and signed as the
///   server's (BRC-104: the reply's signature over its request id,
///   status, signed headers and body verifies under the session's server
///   identity key and nonces).
///   Its `code`, `message` and `data` are kept as sent. A storage server's
///   refusal (`data.code` such as `ERR_TX_REFUSED`) is this: the server
///   says what it did not do.
/// - [`NoAnswer`](Self::NoAnswer): every other failure. No answer was
///   read (the connection dropped after the request was sent), or what
///   was read is not the server's verified answer to this call (another
///   HTTP status, a body that is not this call's JSON-RPC response, a
///   reply not signed by the server). The call may have been carried out:
///   an `internalizeAction` may have been taken. It carries the error the
///   untyped call answers for the same bytes; for a success reply that does
///   not verify (the untyped call answers its result), a `TransportError`
///   that says why. A host decides by the variant, never by an error's
///   text: `NoAnswer`'s text may carry bytes of a reply that was not
///   verified.
///
/// [`WorkerStorageClient`](crate::WorkerStorageClient)'s `*_typed` calls
/// answer it, and a `*_typed` call's success is likewise only a verified
/// reply. `AuthCloudflareError::from` gives the error the untyped call
/// answers for the same reply. The untyped calls read replies as they
/// always have and verify nothing.
#[derive(Debug)]
pub enum StorageCallError {
    /// The server's verified JSON-RPC error answer to this call, as sent
    /// (boxed: the error stays small on the success path).
    Answered(Box<ErrorAnswer>),
    /// No verified answer; the error that says why (the untyped call's).
    NoAnswer(AuthCloudflareError),
}

impl StorageCallError {
    /// The server's answer, if it answered.
    pub fn answer(&self) -> Option<&ErrorAnswer> {
        match self {
            Self::Answered(answer) => Some(answer),
            Self::NoAnswer(_) => None,
        }
    }
}

impl std::fmt::Display for StorageCallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Answered(answer) => write!(f, "RPC error: {answer}"),
            Self::NoAnswer(error) => write!(f, "no answer: {error}"),
        }
    }
}

impl std::error::Error for StorageCallError {}

impl From<StorageCallError> for AuthCloudflareError {
    /// The error the untyped call answers for the same reply: a server's
    /// error answer is the `TransportError` `"RPC error: ..."` it has always
    /// been, and `NoAnswer` carries the untyped call's error.
    fn from(error: StorageCallError) -> Self {
        match error {
            StorageCallError::Answered(answer) => {
                AuthCloudflareError::TransportError(format!("RPC error: {answer}"))
            }
            StorageCallError::NoAnswer(error) => error,
        }
    }
}

/// A JSON-RPC error object the storage server answered, its members as
/// sent. The server's codes and causes are open sets, so `data.code` and
/// `data.cause` are strings and `data` is kept whole: a code this crate has
/// never seen is read, never refused.
///
/// The members of the wallet storage server's refusals (`data.code`, then
/// what it carries): `ERR_TX_REFUSED` (`refusal`, `txid`),
/// `ERR_SPEND_REFUSED` (`txid`, `input`), `ERR_NOT_FINAL` (`txid`,
/// `input: null`, `lockTime`), `ERR_IMMATURE_COINBASE` (`txid`, `input`,
/// `coinbaseHeight`), `ERR_NOT_JUDGED` (`cause`, `txid`, `input`),
/// `ERR_INPUT_UNAVAILABLE` (`outpoint`, `reason`), with `name` (such as
/// `WERR_INVALID_PARAMETER`) and `parameter` (such as `tx`) beside `code`.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct ErrorAnswer {
    /// The JSON-RPC `code` (`-32602` for a refused argument), if an integer.
    pub code: Option<i64>,
    /// The JSON-RPC `message`.
    pub message: Option<String>,
    /// The JSON-RPC `data`, whole, as sent.
    pub data: Option<Value>,
    /// `name` beside `code` (the reference's `WalletError` name), if sent.
    pub name: Option<String>,
    /// `parameter` beside `code` (the argument a refusal names), if sent.
    pub parameter: Option<String>,
    /// The error object whole, as sent.
    pub error: Value,
}

impl ErrorAnswer {
    /// The answer read from a JSON-RPC error object (`error` of the
    /// response).
    pub fn from_error_object(error: Value) -> Self {
        let text = |key: &str| error.get(key).and_then(Value::as_str).map(str::to_string);
        Self {
            code: error.get("code").and_then(Value::as_i64),
            message: text("message"),
            data: error.get("data").filter(|d| !d.is_null()).cloned(),
            name: text("name"),
            parameter: text("parameter"),
            error,
        }
    }

    fn data_text(&self, key: &str) -> Option<&str> {
        self.data.as_ref()?.get(key)?.as_str()
    }

    /// `data.code`: the server's machine-readable refusal
    /// (`ERR_TX_REFUSED`, ...), as sent.
    pub fn data_code(&self) -> Option<&str> {
        self.data_text("code")
    }

    /// `data.cause` (`ERR_NOT_JUDGED`'s: `beforeGenesis`,
    /// `coinEraUnsettled`, `memoryBudget`, `workBudget`, `needsTip`,
    /// `other`, or one added later), as sent.
    pub fn data_cause(&self) -> Option<&str> {
        self.data_text("cause")
    }

    /// `data.refusal` (`ERR_TX_REFUSED`'s: the network's word, such as
    /// `aborted`), as sent.
    pub fn data_refusal(&self) -> Option<&str> {
        self.data_text("refusal")
    }

    /// `data.txid`.
    pub fn data_txid(&self) -> Option<&str> {
        self.data_text("txid")
    }

    /// `data.input`, the input index a refusal names; `None` when absent
    /// or `null` (read `data` to tell the two apart).
    pub fn data_input(&self) -> Option<u64> {
        self.data.as_ref()?.get("input")?.as_u64()
    }
}

impl std::fmt::Display for ErrorAnswer {
    /// The sentence the untyped error has always carried after "RPC error: ".
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let message = self.message.as_deref().unwrap_or("unknown error");
        match (self.code, self.name.as_deref()) {
            (Some(code), _) => write!(f, "JSON-RPC error {code}: {message}"),
            (None, Some(name)) => write!(f, "JSON-RPC error ({name}): {message}"),
            _ => write!(f, "JSON-RPC error: {message}"),
        }
    }
}
