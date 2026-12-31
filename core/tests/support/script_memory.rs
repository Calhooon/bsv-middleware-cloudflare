//! The memory a script's run is allowed by default
//! (`DEFAULT_STACK_MEMORY_LIMIT`), checked by payments built here: which
//! scripts it admits, up to the largest payment a door reads, and where it
//! declines. One set of checks for both targets: `core/tests/script_memory.rs`
//! runs it natively and `tests/workerd` in an isolate.

use bsv_middleware_core::conformance::payment::{
    raw_tx, sender, server_script, Built, NOW, PREFIX, PRICE, SERVER_KEY, SUFFIX,
};
use bsv_middleware_core::{
    verify_brc29_payment_stream_with_limits, PaymentVerdict, SliceSource, UnverifiableReason,
    VerifiedPayment, DEFAULT_PAYMENT_BYTES_LIMIT, DEFAULT_STACK_MEMORY_LIMIT,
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

/// The key library's formula for 64-bit targets, worked for a budget and a
/// payment counted whole as script and as transaction. Its changelog's
/// `[0.12.3]`: "at most `3 * B + 2 * S + 17 * T + 160 KiB` of heap on 64-bit
/// targets, where `S` is the bytes of script and `T` the bytes of the
/// transaction(s) handed in", `B` the memory budget. The published library
/// states no bound for wasm32: there the sum is arithmetic, not a bound.
fn allocated_at_most(budget: usize, payment: usize) -> usize {
    let (a_budget, a_script, a_transaction, fixed) = (3, 2, 17, 163_840);
    a_budget * budget + (a_script + a_transaction) * payment + fixed
}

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
pub const FORMS: [Form; 11] = [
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
    (
        "two elements of 480,000 bytes held through P2PKH, after single-byte opcodes",
        |n| [single_byte_opcodes(n), held_through(480_000)].concat(),
        true,
    ),
    (
        "31,234 empty elements over both stacks, then two of 499,800 bytes held through P2PKH",
        |n| {
            let alt = [
                empties(10_410),
                vec![0x6b; 31_234],
                [0x6c, 0x75].repeat(31_234),
            ]
            .concat();
            [
                single_byte_opcodes(n - alt.len()),
                alt,
                held_through(499_800),
            ]
            .concat()
        },
        true,
    ),
];

/// `OP_0` padded to `n` bytes.
fn padded(n: usize) -> Vec<u8> {
    let mut s = Script::new();
    s.write_opcode(0x00)
        .write_number(i64::try_from(n).expect("a script number"))
        .write_opcode(0x80);
    s.to_binary()
}

/// Four empty elements, then three more for each of `n` `OP_3DUP`.
fn empties(n: usize) -> Vec<u8> {
    [vec![0x00, 0x76, 0x6e], vec![0x6f; n]].concat()
}

/// An element of `n` bytes and its copy under the signature and the key by
/// `OP_2SWAP`, the P2PKH check, and the two dropped.
fn held_through(n: usize) -> Vec<u8> {
    [padded(n), vec![0x76, 0x72], p2pkh(), vec![0x77, 0x77]].concat()
}

/// Scripts of a few bytes or a few kilobytes whose spend is taken by default.
pub fn small() -> Vec<(&'static str, Built)> {
    let mut number = Script::new();
    number.write_opcode(0x51).write_number(700_000);
    let locks = [
        (
            "a number padded to 700,000 bytes and read back",
            [number.to_binary(), vec![0x80, 0x81]].concat(),
        ),
        (
            "27,601 empty elements moved to the alt stack",
            [empties(9_199), vec![0x6b; 27_601], vec![0x51]].concat(),
        ),
        (
            "31,249 empty elements dropped, then an element of 499,900 bytes joined to its copy",
            [
                empties(10_415),
                vec![0x6d; 15_624],
                vec![0x75],
                padded(499_900),
                vec![0x76, 0x7e, 0x75, 0x51],
            ]
            .concat(),
        ),
        ("19 doublings of an element", doubled(19)),
    ];
    locks
        .into_iter()
        .map(|(name, lock)| (name, spend(&lock, 1_000, false, 1).0))
        .collect()
}

/// `OP_2` doubled `n` times by `OP_DUP OP_CAT`.
fn doubled(n: usize) -> Vec<u8> {
    [&[0x52][..], &[0x76, 0x7e].repeat(n), &[0x75, 0x51]].concat()
}

/// The payment over a coin locked by [`doubled`].
pub fn doublings(n: usize) -> Built {
    spend(&doubled(n), 1_000, false, 1).0
}

/// The largest payment a door reads, its script's run counting `peak` bytes at
/// its peak: one element beside the instructions of all the payment's length.
pub fn at_the_largest(peak: usize) -> Built {
    let lock = |n: usize| {
        let element = peak - ELEMENT - (n + 5) * INSTRUCTION;
        [padded(element), vec![0x75], vec![0x61; n], vec![0x51]].concat()
    };
    filled(lock, DEFAULT_PAYMENT_BYTES_LIMIT, false)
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

    for (name, p) in small() {
        let word = judge(&p, None).await;
        check(format!("judged: {name}"), word.is_ok(), format!("{word:?}"));
    }

    // Where it declines.
    let budget = DEFAULT_STACK_MEMORY_LIMIT;
    let named = |word: &Result<VerifiedPayment, PaymentVerdict>| {
        matches!(
            word,
            Err(PaymentVerdict::Unverifiable {
                reason: UnverifiableReason::MemoryNotJudged { budget: b, .. },
            }) if *b == budget as u64
        )
    };
    // The last that is judged: each doubling needs twice the one before.
    let last = if INSTRUCTION == 16 { 22 } else { 23 };
    for (n, taken) in [(last, true), (last + 1, false)] {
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
        let of = |element: usize| {
            let (lock, count) = holding(how, element);
            (spend(&lock, 1_000, false, 1).0, count)
        };
        let held = |element: usize| of(element).1;
        // The largest element the budget holds.
        let times = held(1_000_001) - held(1_000_000);
        let most = 1_000_000 + (budget - held(1_000_000)) / times;
        let (at, count_at) = of(most);
        let (over, count_over) = of(most + 1);
        let taken = judge(&at, None).await;
        let word = judge(&over, None).await;
        check(
            format!("{how}: judged at the budget, declined just over it"),
            count_at <= budget && budget < count_over && taken.is_ok() && named(&word),
            format!("budget {budget}, counts {count_at} and {count_over}: {taken:?}, {word:?}"),
        );
    }
    let taken = judge(&at_the_largest(budget), None).await;
    let word = judge(&at_the_largest(budget + 1), None).await;
    check(
        "the largest payment: judged at the budget, declined just over it".into(),
        taken.is_ok() && named(&word),
        format!("{taken:?}, {word:?}"),
    );

    // Arithmetic, nothing measured: this target's default, the library's
    // formula for 64-bit targets worked with it and the largest payment, and
    // what a byte more of either adds. On wasm32 the sum is no bound.
    let most = allocated_at_most(budget, DEFAULT_PAYMENT_BYTES_LIMIT);
    let (figure, holds) = if INSTRUCTION == 16 {
        (
            16_000_000,
            most == 59_837_440 && most < 64_000_000 && 128_000_000 - most == 68_162_560,
        )
    } else {
        (32_000_000, most == 107_837_440)
    };
    let of_a_byte = (
        allocated_at_most(budget + 1, DEFAULT_PAYMENT_BYTES_LIMIT) - most,
        allocated_at_most(budget, DEFAULT_PAYMENT_BYTES_LIMIT + 1) - most,
    );
    check(
        "the default, and the 64-bit formula worked with it and the largest payment".into(),
        budget == figure && holds && of_a_byte == (3, 19),
        format!("{budget}, {most}, {of_a_byte:?}"),
    );
    checks
}
