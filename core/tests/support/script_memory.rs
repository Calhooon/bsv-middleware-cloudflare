//! The memory a script's run is allowed by default
//! (`default_stack_memory_limit`), checked by payments built here: which
//! scripts it admits at the largest payment a door reads, where it declines,
//! and the two counts of the library it is made of. One set of checks for
//! both targets: `core/tests/script_memory.rs` runs it natively and
//! `tests/workerd` in an isolate.

use bsv_middleware_core::conformance::payment::{
    raw_tx, sender, server_script, Built, NOW, PREFIX, PRICE, SERVER_KEY, SUFFIX,
};
use bsv_middleware_core::{
    default_stack_memory_limit, verify_brc29_payment_stream_with_limits, PaymentVerdict,
    SliceSource, UnverifiableReason, VerifiedPayment, DEFAULT_PAYMENT_BYTES_LIMIT,
};
use bsv_sdk::primitives::bsv::sighash::{
    compute_sighash_dispatched_for_signing, SighashParams, TxInput, TxOutput, SIGHASH_ALL,
    SIGHASH_FORKID,
};
use bsv_sdk::primitives::{hash160, sha256d, to_var_int, PrivateKey};
use bsv_sdk::script::{Script, ScriptChunk};

/// The height every coin here is proven at.
const PROVEN_AT: u32 = 800_000;

/// What the library counts for one instruction of a script.
pub const INSTRUCTION: usize = size_of::<ScriptChunk>();

/// What the library counts for one element beside its bytes.
const ELEMENT: usize = 32;

/// One check: what it says, whether it holds, and the figures it read.
pub struct Check {
    pub name: String,
    pub holds: bool,
    pub detail: String,
}

fn key() -> PrivateKey {
    PrivateKey::from_bytes(&[0x07; 32]).expect("a key")
}

fn p2pkh() -> Vec<u8> {
    let hash = hash160(&key().public_key().to_compressed());
    [&[0x76, 0xa9, 0x14][..], &hash[..], &[0x88, 0xac][..]].concat()
}

/// The payment that spends one coin of `sats` locked by `lock`, proven at
/// [`PROVEN_AT`]: its unlocking script a signature and [`key`]'s public key
/// where `signed`, else empty. `beside` is the length of the script of the
/// output beside the coin, which no input spends.
fn spend(lock: &[u8], sats: u64, signed: bool, beside: usize) -> (Built, usize) {
    let coin = raw_tx(
        1,
        &[([0xaa; 32], 0, vec![])],
        &[(sats, lock.to_vec()), (0, vec![0x51; beside])],
    );
    let id = sha256d(&coin);
    let mut unlock = Script::new();
    if signed {
        let scope = SIGHASH_ALL | SIGHASH_FORKID;
        let digest = compute_sighash_dispatched_for_signing(&SighashParams {
            version: 1,
            inputs: &[TxInput {
                txid: id,
                output_index: 0,
                script: vec![],
                sequence: u32::MAX,
            }],
            outputs: &[TxOutput {
                satoshis: PRICE,
                script: server_script(),
            }],
            locktime: 0,
            input_index: 0,
            subscript: lock,
            satoshis: sats,
            scope,
        });
        let mut signature = key().sign(&digest).expect("signs").to_der();
        signature.push(scope as u8);
        unlock
            .write_bin(&signature)
            .write_bin(&key().public_key().to_compressed());
    }
    let unlock = unlock.to_binary();
    let unlock_len = unlock.len();
    let subject = raw_tx(1, &[(id, 0, unlock)], &[(PRICE, server_script())]);
    let mut bytes = 0x0101_0101u32.to_le_bytes().to_vec();
    bytes.extend(sha256d(&subject));
    bytes.extend(0xEFBE_0002u32.to_le_bytes());
    bytes.push(1);
    bytes.extend(to_var_int(u64::from(PROVEN_AT)));
    bytes.extend([1, 1, 0, 2]);
    bytes.extend(id);
    bytes.extend([2, 1, 0]);
    bytes.extend(&coin);
    bytes.push(0);
    bytes.extend(&subject);
    let mut root = id;
    root.reverse();
    let built = Built {
        bytes,
        subject,
        lock: lock.to_vec(),
        roots: vec![(PROVEN_AT, hex::encode(root))],
    };
    (built, unlock_len)
}

/// The payment of exactly `len` bytes whose coin is locked by `lock` of as
/// much content as that leaves.
pub fn filled(lock: impl Fn(usize) -> Vec<u8>, len: usize, signed: bool) -> Built {
    let (mut content, mut beside) = (len - 1_000, 1);
    // A signature is a byte longer or shorter from one digest to the next: the
    // coin's amount moves until it is 71 bytes and its hash type.
    for sats in 1_000..1_400 {
        let (built, unlock) = spend(&lock(content), sats, signed, beside);
        if signed && unlock != 1 + 72 + 1 + 33 {
            continue;
        }
        if built.bytes.len() == len {
            return built;
        }
        // A byte of content can cost a push's opcode as well: the last few are
        // made up beside the coin.
        match len.checked_sub(built.bytes.len()) {
            Some(few) if few < 16 => beside += few,
            _ => content = content + len - built.bytes.len(),
        }
    }
    panic!("no payment of {len} bytes");
}

/// `p` at the door that takes the server's key, its memory budget `memory`.
pub async fn judge(p: &Built, memory: Option<usize>) -> Result<VerifiedPayment, PaymentVerdict> {
    let case = p.case("a payment", Some(NOW));
    verify_brc29_payment_stream_with_limits(
        SERVER_KEY,
        &sender(),
        PREFIX,
        SUFFIX,
        &mut SliceSource::new(&case.bytes),
        case.output_index,
        case.price,
        Some(&case.headers()),
        None,
        memory,
        None,
    )
    .await
    .expect("a slice is no fault")
}

/// The least budget `p` is not declined memory under: what the library counts
/// at its peak.
pub async fn counted(p: &Built) -> usize {
    let (mut under, mut enough) = (0, 128_000_000);
    while enough - under > 1 {
        let middle = (under + enough) / 2;
        match judge(p, Some(middle)).await {
            Err(word) if word.is_memory_decline() => under = middle,
            _ => enough = middle,
        }
    }
    enough
}

/// A form's name, its lock around `n` bytes of content, and whether its spend
/// is signed.
pub type Form = (&'static str, fn(usize) -> Vec<u8>, bool);

/// The content of an inscription in an `OP_0 OP_IF .. OP_ENDIF` envelope, in
/// pushes of `push` bytes.
fn envelope(n: usize, push: usize) -> Vec<u8> {
    let mut s = Script::new();
    s.write_opcode(0x00)
        .write_opcode(0x63)
        .write_bin(b"ord")
        .write_opcode(0x51)
        .write_bin(b"text/plain")
        .write_opcode(0x00);
    for part in vec![0x61; n].chunks(push.max(1)) {
        s.write_bin(part);
    }
    s.write_opcode(0x68);
    s.to_binary()
}

/// `OP_DUP OP_DROP` for `n` bytes.
fn single_byte_opcodes(n: usize) -> Vec<u8> {
    let mut s = [0x76, 0x75].repeat(n / 2);
    s.resize(n, 0x61);
    s
}

/// Scripts whose spend is taken by default at the largest payment a door
/// reads.
pub const FORMS: [Form; 9] = [
    (
        "an inscription in one push, then P2PKH",
        |n| [envelope(n, n), p2pkh()].concat(),
        true,
    ),
    (
        "P2PKH, then an inscription in one push",
        |n| [p2pkh(), envelope(n, n)].concat(),
        true,
    ),
    (
        "an inscription in pushes of 520 bytes, then P2PKH",
        |n| [envelope(n, 520), p2pkh()].concat(),
        true,
    ),
    (
        "an inscription in pushes of 10 bytes, then P2PKH",
        |n| [envelope(n, 10), p2pkh()].concat(),
        true,
    ),
    (
        "content dropped, then P2PKH",
        |n| {
            let mut s = Script::new();
            s.write_bin(&vec![0x61; n]).write_opcode(0x75);
            [s.to_binary(), p2pkh()].concat()
        },
        true,
    ),
    (
        "content held on the stack through P2PKH",
        |n| {
            // Under the signature and the key by OP_ROT twice; OP_NIP last.
            let mut s = Script::new();
            s.write_bin(&vec![0x61; n])
                .write_opcode(0x7b)
                .write_opcode(0x7b);
            [s.to_binary(), p2pkh(), vec![0x77]].concat()
        },
        true,
    ),
    (
        "single-byte opcodes alone",
        // An element first, for OP_DUP.
        |n| [vec![0x51], single_byte_opcodes(n)].concat(),
        false,
    ),
    (
        "single-byte opcodes, then P2PKH",
        |n| [single_byte_opcodes(n), p2pkh()].concat(),
        true,
    ),
    (
        "one-byte pushes dropped, then P2PKH",
        |n| {
            let mut s = [0x01, 0x61, 0x75].repeat(n / 3);
            s.resize(n, 0x61);
            [s, p2pkh()].concat()
        },
        true,
    ),
];

/// `OP_2` doubled `n` times by `OP_DUP OP_CAT`.
pub fn doublings(n: usize) -> Built {
    let lock = [&[0x52][..], &[0x76, 0x7e].repeat(n), &[0x75, 0x51]].concat();
    spend(&lock, 1_000, false, 1).0
}

/// A lock whose peak is one element of `element` bytes held `times` times
/// over: the script, and what the budget counts at the peak.
fn holding(how: &str, element: usize) -> (Vec<u8>, usize) {
    let mut s = Script::new();
    let mut build = |tail: &[u8]| {
        s.write_opcode(0x00)
            .write_number(i64::try_from(element).expect("a script number"))
            .write_opcode(0x80);
        for op in tail {
            s.write_opcode(*op);
        }
    };
    let (elements, instructions) = match how {
        "an element and its copy" => {
            build(&[0x76, 0x6d]);
            (2, 6)
        }
        // OP_1 is the third element at the peak.
        "two elements of the alt stack" => {
            build(&[0x6b]);
            build(&[0x6b]);
            (2, 9)
        }
        "one element" => {
            build(&[0x75]);
            (1, 5)
        }
        other => panic!("{other}"),
    };
    s.write_opcode(0x51);
    let one = usize::from(instructions == 9) * (1 + ELEMENT);
    (
        s.to_binary(),
        elements * (element + ELEMENT) + instructions * INSTRUCTION + one,
    )
}

/// Every check, in order.
pub async fn checks() -> Vec<Check> {
    let mut checks = Vec::new();
    let mut check = |name: String, holds: bool, detail: String| {
        checks.push(Check {
            name,
            holds,
            detail,
        });
    };

    // The rule is made of two counts of the library's.
    const NOPS: usize = 10_000;
    let nops = [vec![0x61; NOPS], vec![0x51]].concat();
    let count = counted(&spend(&nops, 1_000, false, 1).0).await;
    let want = (NOPS + 1) * INSTRUCTION + 1 + ELEMENT;
    check(
        "default_stack_memory_limit: an instruction counts size_of::<ScriptChunk>()".into(),
        count == want,
        format!("counted {count}, wanted {want}"),
    );
    let (_, dropped, _) = FORMS[4];
    let short = counted(&filled(dropped, 200_000, true)).await;
    let long = counted(&filled(dropped, 300_000, true)).await;
    check(
        "default_stack_memory_limit: a signature check counts three bytes a byte of its script"
            .into(),
        long - short == 3 * 100_000,
        format!("counted {short} and {long} for 100000 bytes more"),
    );

    // What it admits at the largest payment.
    for (name, lock, signed) in FORMS {
        let p = filled(lock, DEFAULT_PAYMENT_BYTES_LIMIT, signed);
        let word = judge(&p, None).await;
        check(
            format!("judged at the largest payment: {name}"),
            word.is_ok(),
            format!("{word:?}"),
        );
    }

    // Where it declines.
    for (n, taken) in [(19, true), (20, false)] {
        let word = judge(&doublings(n), None).await;
        let declined = matches!(&word, Err(w) if w.is_memory_decline());
        check(
            format!("{n} doublings of an element"),
            word.is_ok() == taken && declined != taken,
            format!("{word:?}"),
        );
    }
    for how in [
        "an element and its copy",
        "two elements of the alt stack",
        "one element",
    ] {
        // Every element here is written in three bytes: one length, one budget.
        let of = |element: usize| {
            let (lock, count) = holding(how, element);
            (spend(&lock, 1_000, false, 1).0, count)
        };
        let budget = default_stack_memory_limit(of(1_000_000).0.bytes.len());
        let held = |element: usize| of(element).1;
        // The largest element the budget holds.
        let times = held(1_000_001) - held(1_000_000);
        let most = 1_000_000 + (budget - held(1_000_000)) / times;
        let (at, count_at) = of(most);
        let (over, count_over) = of(most + 1);
        let taken = judge(&at, None).await;
        let word = judge(&over, None).await;
        let named = matches!(
            &word,
            Err(PaymentVerdict::Unverifiable {
                reason: UnverifiableReason::MemoryNotJudged { budget: b, .. },
            }) if *b == budget as u64
        );
        check(
            format!("{how}: judged at the budget, declined just over it"),
            count_at <= budget && budget < count_over && taken.is_ok() && named,
            format!("budget {budget}, counts {count_at} and {count_over}: {taken:?}, {word:?}"),
        );
    }
    checks
}
