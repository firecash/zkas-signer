//! `zkas-signer` — client-side Orchard key primitives for ZKas.
//!
//! Compiled to WebAssembly, this runs entirely in the user's browser / device:
//! it turns a 32-byte seed into a `zkas:` shielded address and signs/verifies
//! ownership messages, **without** the Halo 2 proving circuit. That keeps the WASM
//! small and lets keys never leave the device — the basis for the paper wallet,
//! the on-device mobile signer, and non-custodial web-wallet claims.
//!
//! It deliberately does **not** build shielded *transactions* (that needs the
//! proving circuit); a spend is proven server-side (viewing key only) and signed
//! here (spend key only), per Orchard's prove/sign split.
//!
//! ## Interop
//! `sign` emits `fvk ‖ sig` hex exactly as the `shielded-pay` CLI does, and
//! `verify` accepts the same, so signatures round-trip with the node tooling and
//! the mining pool's signature-authenticated claim.
//!
//! Errors are returned as `String` (surfaced to JS as a thrown value), which keeps
//! the API dependency-light and the native unit tests ergonomic.

use kaspa_addresses::{Address, Prefix, Version};
use kaspa_shielded_core::message::{
    fvk_bytes_from_seed, sign_message, sign_spend_auth_from_seed, verify_message, FVK_LEN, SIG_LEN,
};
use kaspa_shielded_core::orchard_recipient_bytes;
use kaspa_shielded_core::wallet::address_bytes_from_seed;
use orchard::keys::SpendingKey;
use wasm_bindgen::prelude::*;

/// A freshly generated wallet: the secret seed and its public address.
#[wasm_bindgen(getter_with_clone)]
pub struct Wallet {
    /// 32-byte spending seed, hex-encoded. **This is the secret** — whoever holds
    /// it controls the funds.
    pub seed_hex: String,
    /// The `zkas:` shielded address derived from the seed.
    pub address: String,
}

/// A message signature asserting control of an address.
#[wasm_bindgen(getter_with_clone)]
pub struct Signature {
    /// The address the signature asserts control of.
    pub address: String,
    /// `fvk ‖ sig`, hex-encoded (96 + 64 bytes). Discloses viewing capability by
    /// design — the FVK binds the signature to the address.
    pub signature_hex: String,
}

fn prefix_from(network: &str) -> Result<Prefix, String> {
    match network.to_ascii_lowercase().as_str() {
        "mainnet" => Ok(Prefix::Mainnet),
        "testnet" => Ok(Prefix::Testnet),
        "devnet" => Ok(Prefix::Devnet),
        "simnet" => Ok(Prefix::Simnet),
        other => Err(format!("unknown network: {other}")),
    }
}

/// The network an address prefix names, in the words the `network` arguments use.
fn prefix_network_name(p: Prefix) -> &'static str {
    match p {
        Prefix::Mainnet => "mainnet",
        Prefix::Testnet => "testnet",
        Prefix::Devnet => "devnet",
        Prefix::Simnet => "simnet",
        Prefix::KaspaMainnet => "Kaspa mainnet",
    }
}

/// Decode the payment recipient the USER typed into its raw Orchard bytes, refusing an
/// address for any network but `network`.
///
/// The shielded payload is the same 43 bytes on every network; only the prefix says
/// which chain it was issued for. Without this check a `zkastest:` address pasted into a
/// mainnet wallet decodes fine and the device signs a real mainnet payment to it.
fn recipient_on_network(network: &str, to_address: &str) -> Result<[u8; 43], String> {
    let expected = prefix_from(network)?;
    let to_addr = Address::try_from(to_address.trim())
        .map_err(|e| format!("invalid recipient address: {e}"))?;
    if to_addr.prefix != expected {
        return Err(format!(
            "recipient address is for {} but this wallet is on {}",
            prefix_network_name(to_addr.prefix),
            prefix_network_name(expected)
        ));
    }
    orchard_recipient_bytes(&to_addr)
        .ok_or_else(|| "recipient is not a shielded Orchard address".to_string())
}

/// SLIP-44 coin type used in the ZIP-32 path `m/32'/coin'/account'`.
///
/// ZKas is a Kaspa fork and inherits Kaspa's registered coin type. Nothing else
/// implements ZKas's Orchard pool, and Kaspa itself has no shielded pool, so this
/// can never collide with real Kaspa funds — it records lineage.
///
/// **This value is permanent.** Changing it would silently derive different keys
/// from the same recovery phrase, stranding every wallet created before the change.
pub const ZKAS_COIN_TYPE: u32 = 111111;

/// Turn the user's secret — a recovery phrase OR a legacy 64-hex seed — into the
/// 32 bytes every derivation below consumes. This is the ONE place the two forms
/// meet, so every exported function accepts either without further branching.
///
/// LEGACY (64 hex): returned verbatim, so a wallet created before recovery phrases
/// existed derives byte-for-byte the same key it always did. This path must never
/// change.
///
/// PHRASE (BIP-39 words): words -> BIP-39 seed -> ZIP-32 `m/32'/coin'/account'` ->
/// Orchard spending key, which is what Zcash's own wallets do for Orchard. The
/// account index is reserved by the path, so multi-account support later needs no
/// re-backup.
fn resolve_secret(secret: &str) -> Result<[u8; 32], String> {
    let s = secret.trim();
    // A 64-hex string is unambiguously the legacy raw seed: BIP-39 words are never hex.
    if s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit()) {
        let bytes = hex::decode(s).map_err(|e| format!("seed is not hex: {e}"))?;
        return <[u8; 32]>::try_from(bytes.as_slice())
            .map_err(|_| "seed must be exactly 32 bytes (64 hex chars)".to_string());
    }
    if s.is_empty() {
        return Err("enter your recovery phrase".to_string());
    }
    secret_from_phrase(s, "")
}

/// Phrase -> Orchard spending key bytes, with an optional BIP-39 passphrase.
fn secret_from_phrase(phrase: &str, passphrase: &str) -> Result<[u8; 32], String> {
    // Normalise whitespace/case so a phrase typed across lines or capitalised still
    // parses — the words themselves are what matters.
    let cleaned = phrase.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase();
    let mnemonic = bip39::Mnemonic::parse_normalized(&cleaned)
        .map_err(|e| format!("that is not a valid recovery phrase: {e}"))?;
    let seed = mnemonic.to_seed_normalized(passphrase);
    let sk = SpendingKey::from_zip32_seed(&seed, ZKAS_COIN_TYPE, zip32::AccountId::ZERO)
        .map_err(|e| format!("could not derive a key from that phrase: {e:?}"))?;
    Ok(*sk.to_bytes())
}

/// Kept for the paths that genuinely require a raw 32-byte seed.
fn parse_seed(seed_hex: &str) -> Result<[u8; 32], String> {
    resolve_secret(seed_hex)
}

fn parse32(hex_str: &str, what: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(hex_str.trim()).map_err(|e| format!("{what} is not hex: {e}"))?;
    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| format!("{what} must be exactly 32 bytes"))
}

fn address_string(prefix: Prefix, raw: &[u8; 43]) -> String {
    // `String::from(&Address)` yields the bare bech32; `Display` would append a tag.
    String::from(&Address::new(prefix, Version::ShieldedOrchard, raw))
}

fn parse_fvk(fvk_hex: &str) -> Result<orchard::keys::FullViewingKey, String> {
    let bytes = hex::decode(fvk_hex.trim()).map_err(|e| format!("viewing key is not hex: {e}"))?;
    let raw = <[u8; 96]>::try_from(bytes.as_slice()).map_err(|_| "a viewing key is 96 bytes".to_string())?;
    orchard::keys::FullViewingKey::from_bytes(&raw).ok_or_else(|| "not a valid viewing key".to_string())
}

/// The wallet's address at `index` (a whole number below 2^64, as decimal text), from its full
/// viewing key (`fvk_hex`, what [`fvk_hex`] returns). Every such address pays the same wallet and
/// is found by its one scan, the light filter and coinbase recognition included (they cover every
/// index below 2^64). Receive hands out a random index below 2^63 each time it opens. Index 0 is
/// the wallet's main address. A viewing key is enough, so a view-only wallet derives them too.
#[wasm_bindgen]
pub fn address_at(fvk_hex: &str, network: &str, index: &str) -> Result<String, String> {
    let prefix = prefix_from(network)?;
    let fvk = parse_fvk(fvk_hex)?;
    let j: u64 = index.trim().parse().map_err(|_| format!("an address index is a whole number below 2^64, not {index:?}"))?;
    Ok(address_string(prefix, &fvk.address_at(j, orchard::keys::Scope::External).to_raw_address_bytes()))
}

/// The index at which this viewing key derives `address`, as decimal text (0 = the main address),
/// or `None` when the address is not this wallet's: another wallet's, another network's, or not a
/// shielded address at all. The diversifier decrypts to its index under the key and the address
/// is derived again to confirm, so no list of issued addresses is needed.
#[wasm_bindgen]
pub fn address_index(fvk_hex: &str, network: &str, address: &str) -> Result<Option<String>, String> {
    let prefix = prefix_from(network)?;
    let fvk = parse_fvk(fvk_hex)?;
    let Ok(addr) = Address::try_from(address.trim()) else { return Ok(None) };
    if addr.prefix != prefix {
        return Ok(None);
    }
    let Some(raw) = orchard_recipient_bytes(&addr) else { return Ok(None) };
    let Some(orchard_addr) = Option::<orchard::Address>::from(orchard::Address::from_raw_address_bytes(&raw)) else { return Ok(None) };
    let Some(j) = fvk.to_ivk(orchard::keys::Scope::External).diversifier_index(&orchard_addr) else { return Ok(None) };
    let v = j.as_bytes().iter().enumerate().fold(0u128, |v, (i, b)| v | (*b as u128) << (8 * i));
    Ok(Some(v.to_string()))
}

/// Generate a brand-new wallet: a random 32-byte seed (browser CSPRNG) and its
/// `zkas:` address. Retries the negligibly-rare case where a random seed is
/// not a valid Orchard spending key.
#[wasm_bindgen]
pub fn new_wallet(network: &str) -> Result<Wallet, String> {
    let prefix = prefix_from(network)?;
    loop {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|e| format!("CSPRNG failed: {e}"))?;
        if let Some(raw) = address_bytes_from_seed(seed) {
            return Ok(Wallet {
                seed_hex: hex::encode(seed),
                address: address_string(prefix, &raw),
            });
        }
    }
}

/// A freshly generated wallet backed by a recovery phrase.
#[wasm_bindgen(getter_with_clone)]
pub struct MnemonicWallet {
    /// The BIP-39 recovery phrase. **This is the secret** — it restores the wallet
    /// anywhere, forever.
    pub mnemonic: String,
    /// The `zkas:` shielded address the phrase derives.
    pub address: String,
}

/// Generate a new wallet as a **12-word recovery phrase** (128 bits of entropy).
///
/// Twelve words is not a shortcut: an Orchard key lives on the Pallas curve, whose
/// ~128-bit security caps what any seed can buy. A longer phrase would be more to
/// write down for no additional strength — and a phrase people actually finish
/// writing down is the one that saves their funds.
#[wasm_bindgen]
pub fn new_wallet_mnemonic(network: &str) -> Result<MnemonicWallet, String> {
    let prefix = prefix_from(network)?;
    let mut entropy = [0u8; 16];
    getrandom::fill(&mut entropy).map_err(|e| format!("CSPRNG failed: {e}"))?;
    let mnemonic = bip39::Mnemonic::from_entropy(&entropy)
        .map_err(|e| format!("could not build a recovery phrase: {e}"))?;
    let phrase = mnemonic.to_string();
    let secret = secret_from_phrase(&phrase, "")?;
    let raw = address_bytes_from_seed(secret)
        .ok_or_else(|| "derived key is not a valid Orchard spending key".to_string())?;
    Ok(MnemonicWallet { mnemonic: phrase, address: address_string(prefix, &raw) })
}

/// Derive the spending key of ONE ACCOUNT from a recovery phrase, as 64-hex.
///
/// This is what makes one phrase back up many wallets. ZIP-32 gives every account
/// index its own independent key under `m/32'/coin'/account'`, so account 0, 1, 2…
/// are unlinkable on-chain yet all restore from the same twelve words. The result
/// is a plain 32-byte secret, so every existing path — address, viewing key,
/// signing, spending — consumes it unchanged.
///
/// Account 0 is the wallet the phrase creates by default; `add account` simply
/// asks for the next index, and needs no new backup.
#[wasm_bindgen]
pub fn account_seed_hex(mnemonic: &str, account: u32) -> Result<String, String> {
    Ok(hex::encode(account_secret(mnemonic, account)?))
}

/// The `zkas:` address of one account of a recovery phrase, without going through
/// the raw key — so a caller can preview or discover accounts cheaply.
#[wasm_bindgen]
pub fn account_address(mnemonic: &str, network: &str, account: u32) -> Result<String, String> {
    let prefix = prefix_from(network)?;
    let secret = account_secret(mnemonic, account)?;
    let raw = address_bytes_from_seed(secret)
        .ok_or_else(|| "derived key is not a valid Orchard spending key".to_string())?;
    Ok(address_string(prefix, &raw))
}

fn account_secret(mnemonic: &str, account: u32) -> Result<[u8; 32], String> {
    let cleaned = mnemonic.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase();
    let parsed = bip39::Mnemonic::parse_normalized(&cleaned)
        .map_err(|e| format!("that is not a valid recovery phrase: {e}"))?;
    let seed = parsed.to_seed_normalized("");
    let id = zip32::AccountId::try_from(account).map_err(|_| format!("account index {account} is out of range"))?;
    let sk = SpendingKey::from_zip32_seed(&seed, ZKAS_COIN_TYPE, id)
        .map_err(|e| format!("could not derive account {account}: {e:?}"))?;
    Ok(*sk.to_bytes())
}

/// True if `secret` is a well-formed recovery phrase (right words, right checksum).
/// Lets the UI validate what was typed before trying to open a wallet with it.
#[wasm_bindgen]
pub fn is_valid_mnemonic(secret: &str) -> bool {
    let cleaned = secret.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase();
    bip39::Mnemonic::parse_normalized(&cleaned).is_ok()
}

/// Derive the `zkas:` address for an existing seed on a network.
#[wasm_bindgen]
pub fn address_from_seed(seed_hex: &str, network: &str) -> Result<String, String> {
    let prefix = prefix_from(network)?;
    let seed = parse_seed(seed_hex)?;
    let raw = address_bytes_from_seed(seed)
        .ok_or_else(|| "seed is not a valid Orchard spending key".to_string())?;
    Ok(address_string(prefix, &raw))
}

/// Sign `message`, proving control of the seed's address on `network`. The
/// returned `signature_hex` is `fvk ‖ sig`, interoperable with `shielded-pay` and
/// the mining-pool claim verifier.
#[wasm_bindgen]
pub fn sign(seed_hex: &str, network: &str, message: &str) -> Result<Signature, String> {
    let prefix = prefix_from(network)?;
    let seed = parse_seed(seed_hex)?;
    let tag = prefix.to_string();
    let signed = sign_message(seed, tag.as_bytes(), message.as_bytes(), rand::rng())
        .ok_or_else(|| "seed is not a valid Orchard spending key".to_string())?;
    let mut blob = Vec::with_capacity(FVK_LEN + SIG_LEN);
    blob.extend_from_slice(&signed.fvk);
    blob.extend_from_slice(&signed.sig);
    Ok(Signature {
        address: address_string(prefix, &signed.address),
        signature_hex: hex::encode(blob),
    })
}

/// Verify that `signature_hex` (`fvk ‖ sig`) proves control of `address` over
/// `message`. Returns `true` iff valid. The network is taken from the address
/// prefix, matching how the signature was produced.
#[wasm_bindgen]
pub fn verify(address: &str, message: &str, signature_hex: &str) -> Result<bool, String> {
    let addr = Address::try_from(address.trim()).map_err(|e| format!("invalid address: {e}"))?;
    let tag = addr.prefix.to_string();
    let raw = orchard_recipient_bytes(&addr)
        .ok_or_else(|| "address is not a shielded Orchard address".to_string())?;

    let blob =
        hex::decode(signature_hex.trim()).map_err(|e| format!("signature is not hex: {e}"))?;
    if blob.len() != FVK_LEN + SIG_LEN {
        return Err(format!(
            "signature must be {} bytes (fvk||sig); got {}",
            FVK_LEN + SIG_LEN,
            blob.len()
        ));
    }
    let fvk: [u8; FVK_LEN] = blob[..FVK_LEN].try_into().expect("checked length");
    let sig: [u8; SIG_LEN] = blob[FVK_LEN..].try_into().expect("checked length");

    Ok(verify_message(&raw, tag.as_bytes(), message.as_bytes(), &fvk, &sig).is_ok())
}

/// The wallet's full viewing key (`ak ‖ nk ‖ rivk`, 96 bytes) as hex, derived from
/// the seed on-device. Send this to the daemon's non-custodial `/prepare` endpoint so
/// it can scan watch-only and build the payment proof. Grants viewing, not spend.
#[wasm_bindgen]
pub fn fvk_hex(seed_hex: &str) -> Result<String, String> {
    let seed = parse_seed(seed_hex)?;
    let fvk = fvk_bytes_from_seed(seed)
        .ok_or_else(|| "seed is not a valid Orchard spending key".to_string())?;
    Ok(hex::encode(fvk))
}

/// Device half of a **non-custodial payment**. Given the wallet seed and, from the
/// server's `prepare` response, a spend's `alpha` randomizer and the payment `sighash`,
/// returns the 64-byte RedPallas spend-auth signature (hex). The seed never leaves the
/// device; the server applies this signature and broadcasts. No proving circuit.
#[wasm_bindgen]
pub fn sign_spend_auth(
    seed_hex: &str,
    alpha_hex: &str,
    sighash_hex: &str,
) -> Result<String, String> {
    let seed = parse_seed(seed_hex)?;
    let alpha = parse32(alpha_hex, "alpha")?;
    let sighash = parse32(sighash_hex, "sighash")?;
    let sig = sign_spend_auth_from_seed(seed, alpha, sighash)
        .ok_or_else(|| "invalid seed or alpha".to_string())?;
    Ok(hex::encode(sig))
}

/// The ZKas mainnet genesis hash — the shielded sighash's network domain. Pinned
/// here (not taken from the server) so a malicious daemon cannot make the device sign
/// for a different chain, and cannot alter the domain the sighash binds to. Must match
/// `MAINNET_PARAMS.genesis.hash` in consensus.
// ZKas mainnet reset (2026-07-26, Bitcoin-anchored fair-launch), genesis
// b63f7fe8e50402af34790265e299bb1ba63e943b91a59a670e5971b7a9e84e6f.
// MUST equal `MAINNET_PARAMS.genesis.hash` in consensus (zkas-rusty, genesis.rs).
const MAINNET_GENESIS: [u8; 32] = [
    0xb6, 0x3f, 0x7f, 0xe8, 0xe5, 0x04, 0x02, 0xaf, 0x34, 0x79, 0x02, 0x65, 0xe2, 0x99, 0xbb, 0x1b, 0xa6, 0x3e, 0x94, 0x3b, 0x91,
    0xa5, 0x9a, 0x67, 0x0e, 0x59, 0x71, 0xb7, 0xa9, 0xe8, 0x4e, 0x6f,
];

/// The `shielded_sighash_context` of the payment transaction a bundle is carried in —
/// the bytes `payment_tx(vec![]).shielded_sighash_context()` produces. Deterministic
/// and network-independent (transaction version + empty envelope), pinned so the device
/// recomputes the exact sighash the node will check.
const PAYMENT_TX_CONTEXT: &[u8] = &[
    0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

fn parse43(hex_str: &str, name: &str) -> Result<[u8; 43], String> {
    let b = hex::decode(hex_str.trim()).map_err(|_| format!("{name} is not valid hex"))?;
    b.try_into().map_err(|_| format!("{name} must be 43 bytes"))
}

/// **The anti-blind-signing entry point** for the non-custodial send.
///
/// Given the server's `prepare` response, this VERIFIES on the device — using only the
/// wallet's own viewing key — that the unsigned `bundle_hex` really pays `to` the amount
/// `amount_sompi`, with any other output being change back to this wallet, and that the
/// fee the bundle actually pays (its public value balance — **never** a number the
/// server reported) is positive and at most `max_fee_sompi`. Without that ceiling a
/// malicious daemon could burn the wallet's entire change as "fee" — collectable by a
/// miner, plausibly the daemon's own pool — while every commitment check still passed.
/// Only if all of that holds does it recompute the sighash **from the verified bundle
/// itself** (never trusting a server-supplied hash or network domain) and return
/// the RedPallas spend-auth signatures.
///
/// `disclosure_json` is the `disclosure` array from `prepare`, `alphas_json` its
/// `spend_auth` array (`[{index, alpha}]`). A malicious server cannot get a signature
/// for anything but the payment the user asked for: any lie fails a note or value
/// commitment here, and a bundle that dodges the checks won't match the sighash this
/// function signs. Returns `[{index, sig}]` JSON on success, or throws with the reason.
///
/// It does not check the recipient's ciphertext, which needs the memo: a server could write one
/// its recipient never decrypts, or another memo. Prefer [`verify_and_sign_payment_with_memo`].
#[wasm_bindgen]
pub fn verify_and_sign_payment(
    seed_hex: &str,
    network: &str,
    to_address: &str,
    amount_sompi: u64,
    max_fee_sompi: u64,
    bundle_hex: &str,
    disclosure_json: &str,
    alphas_json: &str,
) -> Result<String, String> {
    verify_and_sign_payment_inner(seed_hex, network, to_address, amount_sompi, max_fee_sompi, None, bundle_hex, disclosure_json, alphas_json)
}

/// [`verify_and_sign_payment`], and the recipient's note must be exactly the disclosed note
/// encrypted to them with `memo`: the memo text the payment was prepared with (what was sent to
/// `/prepare`, byte for byte; "" for none). The device rebuilds that encryption from the
/// disclosure, which ZIP 212 makes deterministic, so a server cannot sign off a payment its
/// recipient would never find, or one carrying another memo (which routes deposits at some
/// exchanges and shops). A memo over 512 bytes is refused, as walletd refuses it.
#[wasm_bindgen]
pub fn verify_and_sign_payment_with_memo(
    seed_hex: &str,
    network: &str,
    to_address: &str,
    amount_sompi: u64,
    max_fee_sompi: u64,
    memo: &str,
    bundle_hex: &str,
    disclosure_json: &str,
    alphas_json: &str,
) -> Result<String, String> {
    verify_and_sign_payment_inner(seed_hex, network, to_address, amount_sompi, max_fee_sompi, Some(memo), bundle_hex, disclosure_json, alphas_json)
}

/// The 512-byte memo field a payment carries for `memo`, as walletd writes it: the text's bytes,
/// zero-padded; "" is all zeros.
fn memo_field(memo: &str) -> Result<[u8; 512], String> {
    let b = memo.as_bytes();
    if b.len() > 512 {
        return Err(format!("the memo is {} bytes; a payment carries at most 512", b.len()));
    }
    let mut field = [0u8; 512];
    field[..b.len()].copy_from_slice(b);
    Ok(field)
}

#[allow(clippy::too_many_arguments)]
fn verify_and_sign_payment_inner(
    seed_hex: &str,
    network: &str,
    to_address: &str,
    amount_sompi: u64,
    max_fee_sompi: u64,
    memo: Option<&str>,
    bundle_hex: &str,
    disclosure_json: &str,
    alphas_json: &str,
) -> Result<String, String> {
    use kaspa_shielded_core::bundle::ShieldedBundle;
    use kaspa_shielded_core::payment_check::ActionDisclosure;
    use zkas_signer::{ClaimedIntent, PaymentIntent, PreparedPayment, SoftwareSigner, SpendAuthRequest};

    let seed = parse_seed(seed_hex)?;
    let genesis = match network {
        "mainnet" => MAINNET_GENESIS,
        other => {
            return Err(format!(
                "unknown network {other}; only mainnet is pinned for on-device verification"
            ))
        }
    };
    // Decode the recipient from the address the USER typed — never from the server —
    // so the device binds the payment to the intended destination, and refuse an
    // address issued for another network.
    let to = recipient_on_network(network, to_address)?;
    let memo = memo.map(memo_field).transpose()?;

    let bundle_bytes =
        hex::decode(bundle_hex.trim()).map_err(|_| "bundle_hex is not valid hex".to_string())?;
    let bundle = ShieldedBundle::from_bytes(&bundle_bytes)
        .map_err(|e| format!("bundle_hex does not decode: {e:?}"))?;

    // Parse the server's disclosure.
    #[derive(serde::Deserialize)]
    struct Disc {
        spend_value: u64,
        out_value: u64,
        out_recipient: String,
        out_rseed: String,
        rcv: String,
    }
    let discs: Vec<Disc> =
        serde_json::from_str(disclosure_json).map_err(|e| format!("bad disclosure json: {e}"))?;
    let disclosure: Vec<ActionDisclosure> = discs
        .into_iter()
        .map(|d| {
            Ok(ActionDisclosure {
                spend_value: d.spend_value,
                out_value: d.out_value,
                out_recipient: parse43(&d.out_recipient, "out_recipient")?,
                out_rseed: parse32(&d.out_rseed, "out_rseed")?,
                rcv: parse32(&d.rcv, "rcv")?,
            })
        })
        .collect::<Result<_, String>>()?;

    #[derive(serde::Deserialize)]
    struct AlphaReq {
        index: usize,
        alpha: String,
    }
    #[derive(serde::Serialize)]
    struct SigOut {
        index: usize,
        sig: String,
    }
    let reqs: Vec<AlphaReq> =
        serde_json::from_str(alphas_json).map_err(|e| format!("bad spend_auth json: {e}"))?;
    let spend_auth = reqs
        .into_iter()
        .map(|request| {
            Ok(SpendAuthRequest {
                action_index: request.index,
                alpha: parse32(&request.alpha, "alpha")?,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;

    // All security policy lives in the shared SDK signer. This WASM crate only
    // decodes the existing JSON/hex compatibility format and encodes the result.
    // In this compatibility path the "claims" are the user's own inputs plus the
    // fee the bundle itself pays, so the signer's claims-vs-intent cross-check is
    // trivially satisfied; the checks that bite are the commitment checks and the
    // max-fee ceiling.
    let signer = SoftwareSigner::new(seed).map_err(|e| e.to_string())?;
    let bundle_fee = u64::try_from(bundle.value_balance).unwrap_or(0);
    let prepared = PreparedPayment {
        version: PreparedPayment::VERSION,
        network_domain: genesis,
        tx_context: PAYMENT_TX_CONTEXT.to_vec(),
        bundle,
        disclosure,
        spend_auth,
        claimed: ClaimedIntent {
            recipient: to,
            amount: amount_sompi,
            fee: bundle_fee,
        },
    };
    let intent = PaymentIntent {
        recipient: to,
        amount: amount_sompi,
        max_fee: max_fee_sompi,
    };
    let signatures = match &memo {
        Some(memo) => signer.verify_and_sign_with_memo(&genesis, &intent, memo, &prepared),
        None => signer.verify_and_sign(&genesis, &intent, &prepared),
    }
    .map_err(|e| e.to_string())?;
    let out: Vec<SigOut> = signatures
        .into_iter()
        .map(|signature| SigOut {
            index: signature.action_index,
            sig: hex::encode(signature.signature),
        })
        .collect();
    serde_json::to_string(&out).map_err(|e| format!("serialize sigs: {e}"))
}

/// The hash a poll carries of its proposal text (`Poll::text_hash`), computed **on the device**
/// from the bytes a service handed over (hex), so the screen shows a proposal only if it is the
/// text the poll was defined with.
#[wasm_bindgen]
pub fn poll_text_hash(text_hex: &str) -> Result<String, String> {
    let bytes = hex::decode(text_hex.trim()).map_err(|_| "text_hex is not valid hex".to_string())?;
    Ok(hex::encode(kaspa_shielded_core::vote::text_hash(&bytes)))
}

/// Make a poll definition **on the device** from what its maker typed and the snapshot facts a
/// vote service offered (`GET /snapshot`). Returns the poll's bytes (hex), valid by the poll's
/// own rules; the caller shows [`poll_info`] of them before anything is announced.
///
/// `spec_json`: `{snapshot: {block, daa, leaves, root, nullifiers, spent_hash}, title, choices,
/// open_daa, close_daa (null: never closes), min_weight_sompi, text_hex?, revote, hold ("none",
/// "close", "unspent" or a DAA score), any_anchor, reveal_until?, quorum_sompi?, roll?}`; amounts
/// are decimal strings. With `roll` (a voter roll's id, hex) the poll is voted from that roll's
/// pool and `snapshot` holds the pool's facts (the service's `GET /rolls/:id/snapshot`). The
/// snapshot facts are the service's word: a poll made from wrong ones is refused by every
/// counter that checks it.
#[wasm_bindgen]
pub fn make_poll(network: &str, spec_json: &str) -> Result<String, String> {
    use kaspa_shielded_core::vote::{Hold, Poll, Setup, NEVER};
    let genesis = match network {
        "mainnet" => MAINNET_GENESIS,
        other => return Err(format!("unknown network {other}; only mainnet is pinned for on-device verification")),
    };
    let v: serde_json::Value = serde_json::from_str(spec_json).map_err(|e| format!("bad poll spec: {e}"))?;
    let h32 = |x: &serde_json::Value, what: &str| -> Result<[u8; 32], String> {
        x.as_str().and_then(|t| hex::decode(t.trim()).ok()).and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok()).ok_or_else(|| format!("{what} is not 32 bytes of hex"))
    };
    let num = |x: &serde_json::Value, what: &str| -> Result<u64, String> { x.as_u64().ok_or_else(|| format!("{what} is not a whole number")) };
    let amount = |x: &serde_json::Value, what: &str| -> Result<u64, String> {
        match x {
            serde_json::Value::Null => Ok(0),
            x => x.as_str().and_then(|t| t.trim().parse::<u64>().ok()).ok_or_else(|| format!("{what} is not an amount in sompi")),
        }
    };
    let snap = &v["snapshot"];
    let hold = match &v["hold"] {
        serde_json::Value::Null => Hold::None,
        x if x == "none" => Hold::None,
        x if x == "close" => Hold::UntilClose,
        x if x == "unspent" => Hold::WhileUnspent,
        x => Hold::UntilDaa(num(x, "the hold")?),
    };
    let text_hash = match v["text_hex"].as_str().filter(|t| !t.trim().is_empty()) {
        Some(t) => {
            let bytes = hex::decode(t.trim()).map_err(|_| "text_hex is not valid hex".to_string())?;
            if bytes.len() > kaspa_shielded_core::vote::MAX_TEXT_LEN {
                return Err(format!("the proposal text is longer than {} bytes", kaspa_shielded_core::vote::MAX_TEXT_LEN));
            }
            kaspa_shielded_core::vote::text_hash(&bytes)
        }
        None => [0; 32],
    };
    let poll = Poll {
        network: genesis,
        snapshot_block: h32(&snap["block"], "the snapshot block")?,
        snapshot_daa: num(&snap["daa"], "the snapshot's DAA score")?,
        snapshot_leaves: num(&snap["leaves"], "the snapshot's note count")?,
        snapshot_root: h32(&snap["root"], "the snapshot root")?,
        snapshot_nullifiers: num(&snap["nullifiers"], "the snapshot's spent count")?,
        snapshot_spent_hash: h32(&snap["spent_hash"], "the snapshot's spent-set hash")?,
        open_daa: num(&v["open_daa"], "the opening")?,
        close_daa: if v["close_daa"].is_null() { NEVER } else { num(&v["close_daa"], "the close")? },
        min_weight: amount(&v["min_weight_sompi"], "the smallest ballot")?.max(1),
        text_hash,
        title: v["title"].as_str().ok_or("the poll has no title")?.trim().to_string(),
        choices: v["choices"]
            .as_array()
            .ok_or("the poll has no choices")?
            .iter()
            .map(|c| c.as_str().map(|c| c.trim().to_string()).ok_or_else(|| "a choice is not text".to_string()))
            .collect::<Result<_, _>>()?,
        setup: Setup {
            revote: v["revote"].as_bool().unwrap_or(false),
            hold,
            any_anchor: v["any_anchor"].as_bool().unwrap_or(false),
            reveal_until: if v["reveal_until"].is_null() { None } else { Some(num(&v["reveal_until"], "the end of the reveals")?) },
            roll: if v["roll"].is_null() { None } else { Some(h32(&v["roll"], "the roll")?) },
            quorum: amount(&v["quorum_sompi"], "the quorum")?,
        },
    };
    poll.validate().map_err(|e| e.to_string())?;
    Ok(hex::encode(poll.to_bytes()))
}

/// Decode a poll definition (`kaspa_shielded_core::vote::Poll`, hex) **on the device**, for the
/// screen the user approves a vote on. The id is computed here from the bytes, so what the user
/// sees and what [`sign_ballot`] signs for are the same poll. Returns JSON:
/// `{id, title, choices, text_hash, snapshot_block, snapshot_daa, open_daa, close_daa,
/// min_weight_sompi, mainnet}`.
#[wasm_bindgen]
pub fn poll_info(poll_hex: &str) -> Result<String, String> {
    use kaspa_shielded_core::vote::Poll;
    let bytes = hex::decode(poll_hex.trim()).map_err(|_| "poll_hex is not valid hex".to_string())?;
    let poll = Poll::from_bytes(&bytes).map_err(|e| e.to_string())?;
    Ok(serde_json::json!({
        "id": hex::encode(poll.id()),
        "title": poll.title,
        "choices": poll.choices,
        "text_hash": hex::encode(poll.text_hash),
        "snapshot_block": hex::encode(poll.snapshot_block),
        "snapshot_daa": poll.snapshot_daa,
        "open_daa": poll.open_daa,
        "close_daa": poll.close_daa,
        "never_closes": poll.never_closes(),
        "min_weight_sompi": poll.min_weight.to_string(),
        "mainnet": poll.network == MAINNET_GENESIS,
        "revote": poll.setup.revote,
        // "none", "close", "unspent", or the DAA score the hold ends at.
        "hold": match poll.setup.hold {
            kaspa_shielded_core::vote::Hold::None => serde_json::json!("none"),
            kaspa_shielded_core::vote::Hold::UntilClose => serde_json::json!("close"),
            kaspa_shielded_core::vote::Hold::UntilDaa(d) => serde_json::json!(d),
            kaspa_shielded_core::vote::Hold::WhileUnspent => serde_json::json!("unspent"),
        },
        "any_anchor": poll.setup.any_anchor,
        "sealed": poll.is_sealed(),
        "reveal_until": poll.setup.reveal_until,
        "roll": poll.setup.roll.map(hex::encode),
        // The weight that must be counted for the result to stand; absent when the poll sets none.
        "quorum_sompi": (poll.setup.quorum > 0).then(|| poll.setup.quorum.to_string()),
    })
    .to_string())
}

/// Decode a voter roll ([`kaspa_shielded_core::vote_roll::Roll`]) for display.
#[wasm_bindgen]
pub fn roll_info(roll_hex: &str) -> Result<String, String> {
    let bytes = hex::decode(roll_hex.trim()).map_err(|_| "roll_hex is not valid hex".to_string())?;
    let roll = kaspa_shielded_core::vote_roll::Roll::from_bytes(&bytes).map_err(|e| e.to_string())?;
    Ok(serde_json::json!({
        "id": hex::encode(roll.id()),
        "title": roll.title,
        "snapshot_daa": roll.snapshot_daa,
        "register_open": roll.register_open,
        "register_close": roll.register_close,
        "lock_until": roll.lock_until,
        "has_lock": roll.has_lock(),
        "freeze_daa": roll.freeze_daa(),
        "standing": roll.standing,
        "delegation": roll.delegation,
        "mainnet": roll.network == MAINNET_GENESIS,
    })
    .to_string())
}

/// This wallet's vote address on a roll (raw hex): what another holder pays a delegation to. The
/// vote key behind it is derived from the seed on this device and never leaves it.
#[wasm_bindgen]
pub fn vote_address(seed_hex: &str, roll_hex: &str) -> Result<String, String> {
    let seed = parse_seed(seed_hex)?;
    let bytes = hex::decode(roll_hex.trim()).map_err(|_| "roll_hex is not valid hex".to_string())?;
    let roll = kaspa_shielded_core::vote_roll::Roll::from_bytes(&bytes).map_err(|e| e.to_string())?;
    let vote = kaspa_shielded_core::vote_roll::vote_seed(&seed, &roll.id());
    let address = address_bytes_from_seed(vote).ok_or("the vote key is not a valid key")?;
    Ok(hex::encode(address))
}

/// The salt that seals this wallet's ballot in a sealed poll, derived from the seed, the poll and
/// the ballot's coins (`positions_json`): the same inputs give the same salt, so a reveal lost on
/// this device can be made again from the seed.
#[wasm_bindgen]
pub fn ballot_salt(seed_hex: &str, poll_hex: &str, positions_json: &str) -> Result<String, String> {
    let seed = parse_seed(seed_hex)?;
    let bytes = hex::decode(poll_hex.trim()).map_err(|_| "poll_hex is not valid hex".to_string())?;
    let poll = kaspa_shielded_core::vote::Poll::from_bytes(&bytes).map_err(|e| e.to_string())?;
    let positions: Vec<u64> = serde_json::from_str(positions_json).map_err(|e| format!("bad positions: {e}"))?;
    let tag: Vec<u8> = positions.iter().flat_map(|p| p.to_le_bytes()).collect();
    Ok(hex::encode(kaspa_shielded_core::vote::derive_salt(&seed, &poll.id(), &tag)))
}

/// Device half of a **coin-holder vote**. Given the poll the user approved (`poll_hex`, the
/// definition the app displayed through [`poll_info`]) and the chosen option's index, signs the
/// unsigned ballot `bundle_hex` a prover built (walletd `/api/vote/prepare`).
///
/// The hash signed is recomputed here from the poll definition and the choice, under the poll's
/// own domain. No chain verifies a transaction under that domain, so these signatures cannot
/// move funds whatever the prover put in the bundle; the checks here protect the vote itself:
/// this network, this poll, this choice, anchored at this poll's snapshot.
///
/// `alphas_json` is the `spend_auth` array from the prover (`[{index, alpha}]`). Returns JSON
/// `{weight_sompi, sigs: [{index, sig}]}`: the weight the ballot declares, to show the user.
///
/// A ballot is public once posted: it shows its weight, its choice and the nullifiers of the
/// notes it votes with, so a later spend of those notes can be linked to it.
#[wasm_bindgen]
pub fn sign_ballot(
    seed_hex: &str,
    network: &str,
    poll_hex: &str,
    choice: u8,
    bundle_hex: &str,
    alphas_json: &str,
) -> Result<String, String> {
    sign_ballot_inner(seed_hex, network, poll_hex, choice, None, bundle_hex, alphas_json)
}

/// [`sign_ballot`] for a sealed poll: the signatures cover the choice and `salt_hex` (from
/// [`ballot_salt`]); neither is in the posted ballot. Keep the salt: the ballot counts only once a
/// reveal with it is published after the close. A poll voted from a roll's pool is signed with
/// the wallet's vote key for that roll, which this function derives itself (open or sealed).
#[wasm_bindgen]
pub fn sign_sealed_ballot(
    seed_hex: &str,
    network: &str,
    poll_hex: &str,
    choice: u8,
    salt_hex: &str,
    bundle_hex: &str,
    alphas_json: &str,
) -> Result<String, String> {
    let salt = parse32(salt_hex, "salt")?;
    sign_ballot_inner(seed_hex, network, poll_hex, choice, Some(salt), bundle_hex, alphas_json)
}

/// Device half of a voter-roll registration prepared by a wallet service: check the unsigned
/// registration `bundle_hex` against the roll `roll_hex` and the service's `disclosure_json`,
/// and sign it. The registration spends this wallet's coins under the roll's own domain (no
/// chain takes it as a payment, so it moves nothing); the device refuses unless the whole value
/// goes into pool notes of exactly the sizes in `parts_json` (decimal strings, sompi: what this
/// device asked for) at the vote key it derives itself for this roll, and that key can read
/// each. Returns `{"weight_sompi": "...", "sigs": [{index, sig}]}`.
#[wasm_bindgen]
pub fn sign_registration(
    seed_hex: &str,
    network: &str,
    roll_hex: &str,
    parts_json: &str,
    bundle_hex: &str,
    disclosure_json: &str,
    alphas_json: &str,
) -> Result<String, String> {
    use kaspa_shielded_core::bundle::ShieldedBundle;
    use kaspa_shielded_core::payment_check::ActionDisclosure;
    use kaspa_shielded_core::vote_roll::Roll;
    let parts: Vec<u64> = serde_json::from_str::<Vec<String>>(parts_json)
        .map_err(|e| format!("bad parts json: {e}"))?
        .iter()
        .map(|p| p.trim().parse::<u64>().map_err(|_| "a part is not an amount in sompi".to_string()))
        .collect::<Result<_, _>>()?;
    use zkas_signer::{PreparedRegistration, SoftwareSigner, SpendAuthRequest};

    let seed = parse_seed(seed_hex)?;
    let genesis = match network {
        "mainnet" => MAINNET_GENESIS,
        other => {
            return Err(format!(
                "unknown network {other}; only mainnet is pinned for on-device verification"
            ))
        }
    };
    let roll_bytes =
        hex::decode(roll_hex.trim()).map_err(|_| "roll_hex is not valid hex".to_string())?;
    // The intent is the roll the app showed the user: its id is derived from these bytes here.
    let roll = Roll::from_bytes(&roll_bytes).map_err(|e| e.to_string())?;
    let bundle_bytes =
        hex::decode(bundle_hex.trim()).map_err(|_| "bundle_hex is not valid hex".to_string())?;
    let bundle = ShieldedBundle::from_bytes(&bundle_bytes)
        .map_err(|e| format!("bundle_hex does not decode: {e:?}"))?;

    #[derive(serde::Deserialize)]
    struct Disc {
        spend_value: u64,
        out_value: u64,
        out_recipient: String,
        out_rseed: String,
        rcv: String,
    }
    let discs: Vec<Disc> =
        serde_json::from_str(disclosure_json).map_err(|e| format!("bad disclosure json: {e}"))?;
    let disclosure: Vec<ActionDisclosure> = discs
        .into_iter()
        .map(|d| {
            Ok(ActionDisclosure {
                spend_value: d.spend_value,
                out_value: d.out_value,
                out_recipient: parse43(&d.out_recipient, "out_recipient")?,
                out_rseed: parse32(&d.out_rseed, "out_rseed")?,
                rcv: parse32(&d.rcv, "rcv")?,
            })
        })
        .collect::<Result<_, String>>()?;

    #[derive(serde::Deserialize)]
    struct AlphaReq {
        index: usize,
        alpha: String,
    }
    let reqs: Vec<AlphaReq> =
        serde_json::from_str(alphas_json).map_err(|e| format!("bad spend_auth json: {e}"))?;
    let spend_auth = reqs
        .into_iter()
        .map(|request| {
            Ok(SpendAuthRequest {
                action_index: request.index,
                alpha: parse32(&request.alpha, "alpha")?,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;

    let signer = SoftwareSigner::new(seed).map_err(|e| e.to_string())?;
    let prepared = PreparedRegistration { roll: roll_bytes, bundle, disclosure, spend_auth, parts };
    let authorization = signer
        .sign_registration(&genesis, &roll.id(), &prepared)
        .map_err(|e| e.to_string())?;
    let sigs: Vec<serde_json::Value> = authorization
        .signatures
        .into_iter()
        .map(|s| serde_json::json!({ "index": s.action_index, "sig": hex::encode(s.signature) }))
        .collect();
    Ok(serde_json::json!({ "weight_sompi": authorization.weight.to_string(), "sigs": sigs }).to_string())
}

/// The pool notes a registration of `value_sompi` (decimal string) is split into when the wallet
/// hides its amount: standard sizes (1, 2 or 5 times a power of ten) first, the remainder last.
/// JSON array of decimal strings, at most `max_notes` (1 to 4).
#[wasm_bindgen]
pub fn registration_parts(value_sompi: &str, max_notes: usize) -> Result<String, String> {
    let value: u64 = value_sompi.trim().parse().map_err(|_| "not an amount in sompi".to_string())?;
    let parts: Vec<String> = kaspa_shielded_core::vote_roll::standard_parts(value, max_notes).iter().map(|p| p.to_string()).collect();
    Ok(serde_json::json!(parts).to_string())
}

fn sign_ballot_inner(
    seed_hex: &str,
    network: &str,
    poll_hex: &str,
    choice: u8,
    salt: Option<[u8; 32]>,
    bundle_hex: &str,
    alphas_json: &str,
) -> Result<String, String> {
    use kaspa_shielded_core::bundle::ShieldedBundle;
    use kaspa_shielded_core::vote::Poll;
    use zkas_signer::{BallotIntent, PreparedBallot, SoftwareSigner, SpendAuthRequest};

    let seed = parse_seed(seed_hex)?;
    let genesis = match network {
        "mainnet" => MAINNET_GENESIS,
        other => {
            return Err(format!(
                "unknown network {other}; only mainnet is pinned for on-device verification"
            ))
        }
    };
    let poll_bytes =
        hex::decode(poll_hex.trim()).map_err(|_| "poll_hex is not valid hex".to_string())?;
    // The intent is the poll the app showed the user: its id is derived from these bytes here.
    let poll = Poll::from_bytes(&poll_bytes).map_err(|e| e.to_string())?;
    let bundle_bytes =
        hex::decode(bundle_hex.trim()).map_err(|_| "bundle_hex is not valid hex".to_string())?;
    let bundle = ShieldedBundle::from_bytes(&bundle_bytes)
        .map_err(|e| format!("bundle_hex does not decode: {e:?}"))?;

    #[derive(serde::Deserialize)]
    struct AlphaReq {
        index: usize,
        alpha: String,
    }
    let reqs: Vec<AlphaReq> =
        serde_json::from_str(alphas_json).map_err(|e| format!("bad spend_auth json: {e}"))?;
    let spend_auth = reqs
        .into_iter()
        .map(|request| {
            Ok(SpendAuthRequest {
                action_index: request.index,
                alpha: parse32(&request.alpha, "alpha")?,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;

    let signer = SoftwareSigner::new(seed).map_err(|e| e.to_string())?;
    let intent = BallotIntent { poll_id: poll.id(), choice, salt };
    let prepared = PreparedBallot {
        version: PreparedBallot::VERSION,
        poll: poll_bytes,
        choice,
        bundle,
        spend_auth,
    };
    let authorization = signer
        .sign_ballot(&genesis, &intent, &prepared)
        .map_err(|e| e.to_string())?;
    let sigs: Vec<serde_json::Value> = authorization
        .signatures
        .into_iter()
        .map(|s| serde_json::json!({ "index": s.action_index, "sig": hex::encode(s.signature) }))
        .collect();
    Ok(serde_json::json!({ "weight_sompi": authorization.weight.to_string(), "sigs": sigs }).to_string())
}

#[cfg(test)]
mod tests {
    /// Receive's addresses: index 0 is the main address; any index derives an address of this
    /// wallet whose index reads back; another wallet's, another network's and garbage are not.
    #[test]
    fn addresses_at_any_index_read_back_their_index() {
        let w = new_wallet("mainnet").unwrap();
        let fvk = fvk_hex(&w.seed_hex).unwrap();
        assert_eq!(address_at(&fvk, "mainnet", "0").unwrap(), w.address, "index 0 is the main address");
        assert_eq!(address_index(&fvk, "mainnet", &w.address).unwrap().as_deref(), Some("0"));
        for index in ["1", "257", "6501211423170836209", "9223372036854775807", "18446744073709551615"] {
            let a = address_at(&fvk, "mainnet", index).unwrap();
            assert_ne!(a, w.address);
            assert!(a.starts_with("zkas:"), "{a}");
            assert_eq!(address_index(&fvk, "mainnet", &a).unwrap().as_deref(), Some(index), "{index}");
        }
        let a1 = address_at(&fvk, "mainnet", "1").unwrap();
        assert_ne!(a1, address_at(&fvk, "mainnet", "2").unwrap(), "each index its own address");
        let other = new_wallet("mainnet").unwrap();
        assert_eq!(address_index(&fvk, "mainnet", &other.address).unwrap(), None, "another wallet's address");
        let other_far = address_at(&fvk_hex(&other.seed_hex).unwrap(), "mainnet", "6501211423170836209").unwrap();
        assert_eq!(address_index(&fvk, "mainnet", &other_far).unwrap(), None, "another wallet's address at the same index");
        let testnet = address_at(&fvk, "testnet", "5").unwrap();
        assert_eq!(address_index(&fvk, "mainnet", &testnet).unwrap(), None, "the same key's address on another network");
        assert_eq!(address_index(&fvk, "mainnet", "zkas:nonsense").unwrap(), None);
        assert_eq!(address_index(&fvk, "mainnet", "").unwrap(), None);
        assert!(address_at(&fvk, "mainnet", "18446744073709551616").is_err(), "2^64 is out of range");
        assert!(address_at(&fvk, "mainnet", "-1").is_err());
        assert!(address_at(&fvk, "mainnet", "seven").is_err());
        assert!(address_at("00", "mainnet", "1").is_err(), "not a viewing key");
        assert!(address_at(&fvk, "moonnet", "1").is_err());
    }

    #[test]
    fn poll_text_hash_is_the_polls() {
        assert_eq!(poll_text_hash(&hex::encode(b"proposal")).unwrap(), hex::encode(kaspa_shielded_core::vote::text_hash(b"proposal")));
        assert!(poll_text_hash("zz").is_err());
    }

    use super::*;

    fn test_poll() -> kaspa_shielded_core::vote::Poll {
        kaspa_shielded_core::vote::Poll {
            network: MAINNET_GENESIS,
            snapshot_block: [3; 32],
            snapshot_daa: 10,
            snapshot_leaves: 100,
            snapshot_root: [4; 32],
            snapshot_nullifiers: 5,
            snapshot_spent_hash: [6; 32],
            open_daa: 20,
            close_daa: 30,
            min_weight: 1,
            text_hash: [0; 32],
            title: "Fund the audit".into(),
            choices: vec!["yes".into(), "no".into()],
            setup: Default::default(),
        }
    }

    fn ballot_bundle(poll: &kaspa_shielded_core::vote::Poll) -> String {
        let mut b = kaspa_shielded_core::bundle::ShieldedBundle {
            actions: vec![],
            flags: 0,
            value_balance: 700,
            anchor: poll.snapshot_root,
            proof: vec![],
            binding_sig: [0; 64],
            burn: None,
            anchor_block: None,
        };
        b.set_anchor_block(poll.snapshot_block);
        hex::encode(b.to_bytes())
    }

    #[test]
    fn make_poll_builds_the_poll_its_maker_typed_and_refuses_one_that_breaks_the_rules() {
        let spec = |extra: serde_json::Value| {
            let mut v = serde_json::json!({
                "snapshot": { "block": hex::encode([3u8; 32]), "daa": 1000, "leaves": 100, "root": hex::encode([4u8; 32]), "nullifiers": 5, "spent_hash": hex::encode([6u8; 32]) },
                "title": " Fund the audit ", "choices": ["yes", "no"], "open_daa": 1100, "close_daa": 5000, "min_weight_sompi": "1",
            });
            for (k, x) in extra.as_object().unwrap() {
                v[k] = x.clone();
            }
            v.to_string()
        };
        let plain = make_poll("mainnet", &spec(serde_json::json!({}))).unwrap();
        let info: serde_json::Value = serde_json::from_str(&poll_info(&plain).unwrap()).unwrap();
        assert_eq!((info["title"].as_str(), info["close_daa"].as_u64(), info["mainnet"].as_bool()), (Some("Fund the audit"), Some(5000), Some(true)));
        assert_eq!(info["text_hash"], hex::encode([0u8; 32]));
        assert!(info["quorum_sompi"].is_null());
        // Every option reaches the definition, and so the id.
        let full = make_poll(
            "mainnet",
            &spec(serde_json::json!({ "revote": true, "hold": "close", "reveal_until": 6000, "quorum_sompi": "700", "text_hex": hex::encode(b"proposal") })),
        )
        .unwrap();
        let info: serde_json::Value = serde_json::from_str(&poll_info(&full).unwrap()).unwrap();
        assert_eq!((info["revote"].as_bool(), info["hold"].as_str(), info["reveal_until"].as_u64(), info["quorum_sompi"].as_str()), (Some(true), Some("close"), Some(6000), Some("700")));
        assert_eq!(info["text_hash"], poll_text_hash(&hex::encode(b"proposal")).unwrap());
        assert_ne!(info["id"], serde_json::from_str::<serde_json::Value>(&poll_info(&plain).unwrap()).unwrap()["id"]);
        let never = make_poll("mainnet", &spec(serde_json::json!({ "close_daa": null, "hold": "unspent", "any_anchor": true, "revote": true }))).unwrap();
        assert_eq!(serde_json::from_str::<serde_json::Value>(&poll_info(&never).unwrap()).unwrap()["never_closes"], true);
        // Refused: rules of the poll itself, and anything unreadable.
        for bad in [
            serde_json::json!({ "open_daa": 900 }),
            serde_json::json!({ "choices": ["only"] }),
            serde_json::json!({ "reveal_until": 4000 }),
            serde_json::json!({ "close_daa": null, "hold": "close" }),
            serde_json::json!({ "any_anchor": true }),
            serde_json::json!({ "quorum_sompi": "many" }),
            serde_json::json!({ "title": "" }),
        ] {
            assert!(make_poll("mainnet", &spec(bad.clone())).is_err(), "{bad}");
        }
        assert!(make_poll("testnet", &spec(serde_json::json!({}))).is_err());
        // A poll voted from a roll's pool names the roll; it cannot also hold coins.
        let rid = hex::encode([9u8; 32]);
        let private = make_poll("mainnet", &spec(serde_json::json!({ "roll": rid, "reveal_until": 6000 }))).unwrap();
        let info: serde_json::Value = serde_json::from_str(&poll_info(&private).unwrap()).unwrap();
        assert_eq!((info["roll"].as_str(), info["sealed"].as_bool()), (Some(rid.as_str()), Some(true)));
        assert!(make_poll("mainnet", &spec(serde_json::json!({ "roll": rid, "hold": "close" }))).is_err());
        assert!(make_poll("mainnet", &spec(serde_json::json!({ "roll": "abcd" }))).is_err());
    }

    #[test]
    fn poll_info_shows_the_poll_the_ballot_is_signed_for() {
        let poll = test_poll();
        let info: serde_json::Value =
            serde_json::from_str(&poll_info(&hex::encode(poll.to_bytes())).unwrap()).unwrap();
        assert_eq!(info["id"], hex::encode(poll.id()));
        assert_eq!(info["title"], "Fund the audit");
        assert_eq!(info["choices"][1], "no");
        assert_eq!(info["mainnet"], true);
        assert!(poll_info("00").is_err());
    }

    #[test]
    fn sealed_ballots_and_roll_polls_are_signed_on_the_device() {
        use kaspa_shielded_core::vote::{Hold, ballot_sighash_with};
        let w = new_wallet("mainnet").unwrap();
        let mut sealed = test_poll();
        sealed.setup.reveal_until = Some(40);
        sealed.setup.hold = Hold::UntilClose;
        let sealed_hex = hex::encode(sealed.to_bytes());
        let info: serde_json::Value = serde_json::from_str(&poll_info(&sealed_hex).unwrap()).unwrap();
        assert_eq!((info["sealed"].as_bool(), info["reveal_until"].as_u64(), info["hold"].as_str()), (Some(true), Some(40), Some("close")));
        let salt = ballot_salt(&w.seed_hex, &sealed_hex, "[3,7]").unwrap();
        assert_eq!(salt, ballot_salt(&w.seed_hex, &sealed_hex, "[3,7]").unwrap(), "the same coins give the same salt");
        assert_ne!(salt, ballot_salt(&w.seed_hex, &sealed_hex, "[3]").unwrap());
        // A sealed poll is not signed without the salt.
        assert!(sign_ballot(&w.seed_hex, "mainnet", &sealed_hex, 1, &ballot_bundle(&sealed), "[]").is_err());
        let out: serde_json::Value =
            serde_json::from_str(&sign_sealed_ballot(&w.seed_hex, "mainnet", &sealed_hex, 1, &salt, &ballot_bundle(&sealed), "[]").unwrap()).unwrap();
        assert_eq!(out["weight_sompi"], "700");
        // The hash signed covers the salt: another salt is another hash.
        let b = kaspa_shielded_core::bundle::ShieldedBundle::from_bytes(&hex::decode(ballot_bundle(&sealed)).unwrap()).unwrap();
        let s1 = parse32(&salt, "salt").unwrap();
        assert_ne!(ballot_sighash_with(&sealed, 1, Some(&s1), &b), ballot_sighash_with(&sealed, 1, Some(&[0; 32]), &b));
        // A roll: its vote address is the wallet's own per roll, not the wallet's address.
        let roll = kaspa_shielded_core::vote_roll::Roll {
            network: MAINNET_GENESIS,
            snapshot_block: [3; 32],
            snapshot_daa: 10,
            snapshot_leaves: 100,
            snapshot_root: [4; 32],
            snapshot_nullifiers: 5,
            snapshot_spent_hash: [6; 32],
            register_open: 11,
            register_close: 20,
            lock_until: 25,
            standing: true,
            delegation: false,
            title: "Roll".into(),
        };
        let roll_hex = hex::encode(roll.to_bytes());
        let va = vote_address(&w.seed_hex, &roll_hex).unwrap();
        assert_eq!(va, vote_address(&w.seed_hex, &roll_hex).unwrap());
        assert_ne!(va, hex::encode(address_bytes_from_seed(parse_seed(&w.seed_hex).unwrap()).unwrap()), "not the wallet address");
        let ri: serde_json::Value = serde_json::from_str(&roll_info(&roll_hex).unwrap()).unwrap();
        assert_eq!((ri["has_lock"].as_bool(), ri["freeze_daa"].as_u64(), ri["standing"].as_bool()), (Some(true), Some(25), Some(true)));
    }

    #[test]
    fn sign_ballot_signs_only_a_ballot_of_the_approved_poll() {
        let w = new_wallet("mainnet").unwrap();
        let poll = test_poll();
        let poll_hex = hex::encode(poll.to_bytes());
        let out: serde_json::Value = serde_json::from_str(
            &sign_ballot(&w.seed_hex, "mainnet", &poll_hex, 1, &ballot_bundle(&poll), "[]").unwrap(),
        )
        .unwrap();
        assert_eq!(out["weight_sompi"], "700");
        // Another network name, a choice the poll lacks, a poll of another chain.
        assert!(sign_ballot(&w.seed_hex, "devnet", &poll_hex, 1, &ballot_bundle(&poll), "[]").is_err());
        assert!(sign_ballot(&w.seed_hex, "mainnet", &poll_hex, 2, &ballot_bundle(&poll), "[]").is_err());
        let mut foreign = poll.clone();
        foreign.network = [9; 32];
        let foreign_hex = hex::encode(foreign.to_bytes());
        assert!(sign_ballot(&w.seed_hex, "mainnet", &foreign_hex, 1, &ballot_bundle(&foreign), "[]").is_err());
        // A bundle anchored anywhere but the poll's snapshot (a real payment is).
        let mut elsewhere = poll.clone();
        elsewhere.snapshot_root = [8; 32];
        assert!(sign_ballot(&w.seed_hex, "mainnet", &poll_hex, 1, &ballot_bundle(&elsewhere), "[]").is_err());
    }

    #[test]
    fn new_wallet_roundtrips_address() {
        let w = new_wallet("mainnet").unwrap();
        assert!(w.address.starts_with("zkas:"), "got {}", w.address);
        // Re-deriving from the seed yields the same address (deterministic).
        let again = address_from_seed(&w.seed_hex, "mainnet").unwrap();
        assert_eq!(w.address, again);
    }

    /// THE BACKWARD-COMPATIBILITY LOCK. Every wallet created before recovery
    /// phrases existed holds a raw 64-hex seed, and those 32 bytes ARE its Orchard
    /// spending key. Adding phrases must not touch that path: this pins a fixed
    /// seed to the address it has always produced, so any future change to
    /// `resolve_secret` that would stranded an existing wallet fails here first.
    #[test]
    fn legacy_hex_seed_derivation_is_unchanged() {
        let seed = [7u8; 32];
        let seed_hex = hex::encode(seed);
        // The address the old code produced: address_bytes_from_seed(raw bytes).
        let expected = address_string(Prefix::Mainnet, &address_bytes_from_seed(seed).unwrap());
        assert_eq!(address_from_seed(&seed_hex, "mainnet").unwrap(), expected);
        // And the resolver hands back those exact bytes — no derivation applied.
        assert_eq!(resolve_secret(&seed_hex).unwrap(), seed);
    }

    #[test]
    fn mnemonic_wallet_roundtrips_and_is_deterministic() {
        let w = new_wallet_mnemonic("mainnet").unwrap();
        assert_eq!(w.mnemonic.split_whitespace().count(), 12, "12 words: {}", w.mnemonic);
        assert!(w.address.starts_with("zkas:"), "got {}", w.address);
        // The phrase alone restores the same wallet, which is the whole promise.
        assert_eq!(address_from_seed(&w.mnemonic, "mainnet").unwrap(), w.address);
        // Every secret-taking entry point accepts the phrase, not just addresses.
        let sig = sign(&w.mnemonic, "mainnet", "hello").unwrap();
        assert_eq!(sig.address, w.address);
        assert!(verify(&w.address, "hello", &sig.signature_hex).unwrap());
        assert!(fvk_hex(&w.mnemonic).is_ok());
    }

    /// Formatting must not change which wallet a phrase opens: a phrase pasted with
    /// odd spacing, newlines or capitals is the SAME phrase, and silently deriving a
    /// different (empty) wallet from it would look exactly like lost funds.
    #[test]
    fn mnemonic_is_insensitive_to_spacing_and_case() {
        let w = new_wallet_mnemonic("mainnet").unwrap();
        let words: Vec<&str> = w.mnemonic.split_whitespace().collect();
        let messy = format!("  {}\n  {}  ", words[..6].join("  ").to_uppercase(), words[6..].join("\n"));
        assert_eq!(address_from_seed(&messy, "mainnet").unwrap(), w.address);
    }

    #[test]
    fn invalid_phrases_are_refused_not_silently_accepted() {
        // Wrong checksum (real words, invalid combination) must not open a wallet.
        let bad = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon";
        assert!(!is_valid_mnemonic(bad));
        assert!(address_from_seed(bad, "mainnet").is_err());
        assert!(!is_valid_mnemonic("not actually words at all"));
        assert!(address_from_seed("", "mainnet").is_err());
    }

    /// One phrase, many wallets. Each account index is its own independent key —
    /// unlinkable on-chain — yet all of them restore from the same twelve words,
    /// which is the whole point: ONE backup covers every account.
    #[test]
    fn accounts_derive_distinct_wallets_from_one_phrase() {
        let w = new_wallet_mnemonic("mainnet").unwrap();
        let a0 = account_address(&w.mnemonic, "mainnet", 0).unwrap();
        let a1 = account_address(&w.mnemonic, "mainnet", 1).unwrap();
        let a2 = account_address(&w.mnemonic, "mainnet", 2).unwrap();
        // Account 0 IS the wallet the phrase creates by default — otherwise adding
        // accounts would silently orphan the user's original wallet.
        assert_eq!(a0, w.address, "account 0 must be the phrase's default wallet");
        assert_ne!(a0, a1);
        assert_ne!(a1, a2);
        // Deterministic: the same index always returns the same wallet.
        assert_eq!(account_address(&w.mnemonic, "mainnet", 1).unwrap(), a1);
        // And the account key feeds every existing path unchanged.
        let seed1 = account_seed_hex(&w.mnemonic, 1).unwrap();
        assert_eq!(seed1.len(), 64);
        assert_eq!(address_from_seed(&seed1, "mainnet").unwrap(), a1);
        assert!(fvk_hex(&seed1).is_ok());
    }

    /// A phrase and a raw seed are different secrets and must never collide.
    #[test]
    fn phrase_and_hex_paths_are_distinct() {
        let w = new_wallet_mnemonic("mainnet").unwrap();
        let derived = resolve_secret(&w.mnemonic).unwrap();
        assert_ne!(derived, [0u8; 32]);
        // The derived key is a ZIP-32 child, not the BIP-39 seed's first 32 bytes.
        assert!(is_valid_mnemonic(&w.mnemonic));
    }

    #[test]
    fn sign_then_verify_succeeds() {
        let w = new_wallet("mainnet").unwrap();
        let sig = sign(&w.seed_hex, "mainnet", "i control this address").unwrap();
        assert_eq!(sig.address, w.address);
        assert!(verify(&w.address, "i control this address", &sig.signature_hex).unwrap());
    }

    #[test]
    fn wrong_message_fails_verify() {
        let w = new_wallet("mainnet").unwrap();
        let sig = sign(&w.seed_hex, "mainnet", "message A").unwrap();
        assert!(!verify(&w.address, "message B", &sig.signature_hex).unwrap());
    }

    #[test]
    fn other_seed_cannot_forge() {
        let victim = new_wallet("mainnet").unwrap();
        let attacker = new_wallet("mainnet").unwrap();
        let atk_sig = sign(&attacker.seed_hex, "mainnet", "pay me").unwrap();
        // Attacker's signature does not verify against the victim's address.
        assert!(!verify(&victim.address, "pay me", &atk_sig.signature_hex).unwrap());
    }

    #[test]
    fn testnet_address_prefix() {
        let w = new_wallet("testnet").unwrap();
        assert!(w.address.starts_with("zkastest:"), "got {}", w.address);
    }

    #[test]
    fn bad_seed_length_is_error() {
        assert!(address_from_seed("abcd", "mainnet").is_err());
        assert!(sign("abcd", "mainnet", "x").is_err());
    }

    #[test]
    fn unknown_network_is_error() {
        assert!(new_wallet("bitcoin").is_err());
    }

    fn addr_on(prefix: Prefix) -> String {
        address_string(prefix, &[7u8; 43])
    }

    #[test]
    fn a_recipient_on_the_wallets_network_is_accepted() {
        for (net, p) in [
            ("mainnet", Prefix::Mainnet),
            ("testnet", Prefix::Testnet),
            ("devnet", Prefix::Devnet),
            ("simnet", Prefix::Simnet),
        ] {
            assert_eq!(recipient_on_network(net, &addr_on(p)).unwrap(), [7u8; 43]);
        }
    }

    #[test]
    fn a_recipient_on_another_network_is_refused() {
        assert_eq!(
            recipient_on_network("mainnet", &addr_on(Prefix::Testnet)).unwrap_err(),
            "recipient address is for testnet but this wallet is on mainnet"
        );
        assert_eq!(
            recipient_on_network("testnet", &addr_on(Prefix::Mainnet)).unwrap_err(),
            "recipient address is for mainnet but this wallet is on testnet"
        );
        for p in [Prefix::Devnet, Prefix::Simnet, Prefix::KaspaMainnet] {
            let e = recipient_on_network("mainnet", &addr_on(p)).unwrap_err();
            assert!(e.starts_with("recipient address is for ") && e.ends_with("this wallet is on mainnet"), "{e}");
        }
    }

    /// The payment signer refuses a testnet recipient on mainnet before it looks at the
    /// bundle: no bundle, however well-formed, gets signed for it.
    #[test]
    fn verify_and_sign_payment_refuses_a_testnet_recipient_on_mainnet() {
        let seed = "ab".repeat(32);
        let e = verify_and_sign_payment(&seed, "mainnet", &addr_on(Prefix::Testnet), 1_000, 10_000, "00", "[]", "[]")
            .unwrap_err();
        assert_eq!(e, "recipient address is for testnet but this wallet is on mainnet");
        // The same payload under the mainnet prefix gets past the recipient check (and
        // then fails on the bundle, which is not a bundle).
        let e = verify_and_sign_payment(&seed, "mainnet", &addr_on(Prefix::Mainnet), 1_000, 10_000, "00", "[]", "[]")
            .unwrap_err();
        assert!(e.contains("bundle_hex"), "{e}");
    }

    /// The memo variant runs the same recipient checks first, and refuses a memo no payment can
    /// carry before anything else is read. (The re-encryption itself is tested where it lives,
    /// in kaspa-shielded-core's payment_check and zkas-signer's verify_and_sign_with_memo.)
    #[test]
    fn verify_and_sign_payment_with_memo_checks_the_recipient_and_the_memo_size() {
        let seed = "ab".repeat(32);
        let e = verify_and_sign_payment_with_memo(&seed, "mainnet", &addr_on(Prefix::Testnet), 1_000, 10_000, "hi", "00", "[]", "[]")
            .unwrap_err();
        assert_eq!(e, "recipient address is for testnet but this wallet is on mainnet");
        let e = verify_and_sign_payment_with_memo(&seed, "mainnet", &addr_on(Prefix::Mainnet), 1_000, 10_000, &"x".repeat(513), "00", "[]", "[]")
            .unwrap_err();
        assert_eq!(e, "the memo is 513 bytes; a payment carries at most 512");
        let e = verify_and_sign_payment_with_memo(&seed, "mainnet", &addr_on(Prefix::Mainnet), 1_000, 10_000, &"x".repeat(512), "00", "[]", "[]")
            .unwrap_err();
        assert!(e.contains("bundle_hex"), "{e}");
        assert_eq!(memo_field("").unwrap(), [0u8; 512]);
        assert_eq!(&memo_field("é").unwrap()[..3], &[0xc3, 0xa9, 0]);
    }
}
