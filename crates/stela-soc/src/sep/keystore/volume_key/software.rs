//! The APFS software-encryption key envelopes used by Intel Macs without a
//! T2 and portable disks. The password-derived key opens the KEK, which in
//! turn opens the volume's XTS key. Hardware-bound envelopes have a
//! different format and require their original hardware.
use super::super::{dictionary::element, keybag::Derivation};
use crate::Result;
use hmac::{Hmac, Mac};
use stela_contracts::refuse;
use stela_crypto::{
    Aes256, Sha256,
    cipher::{Block, BlockDecrypt, KeyInit},
    digest::Digest,
};
use zeroize::Zeroizing;

const COOKIE: &[u8] = &[0x01, 0x16, 0x20, 0x17, 0x15, 0x05];
const WRAPPED_BYTES: usize = 40;
const MAX_ITERATIONS: u32 = 10_000_000;
// APFS_FV_PERSONAL_RECOVERY_KEY_UUID, in the keybag's byte order.
const PERSONAL_RECOVERY: [u8; 16] =
    *b"\xeb\xc6\xc0\x64\x00\x00\x11\xaa\xaa\x11\x00\x30\x65\x43\xec\xac";

pub(in crate::sep::keystore) const PASSPHRASE_REQUIRED: &str =
    "SEP software APFS volume requires a passphrase";
pub(in crate::sep::keystore) const USER_PASSPHRASE_MISMATCH: &str =
    "SEP software APFS passphrase does not open the user key record";
pub(in crate::sep::keystore) const RECOVERY_PASSPHRASE_MISMATCH: &str =
    "SEP software APFS passphrase does not open the personal recovery key record";

pub(super) struct Envelope {
    pub id: [u8; 16],
    wrapped: [u8; WRAPPED_BYTES],
    password: Option<PasswordParameters>,
}

struct PasswordParameters {
    iterations: u32,
    salt: [u8; 16],
}

pub(super) fn recognizes(bytes: &[u8]) -> bool {
    bytes.first() == Some(&0x30)
}

impl Envelope {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        // APFS keybag envelopes use the DER layout documented by libfsapfs:
        // a checksum over the context-specific record, followed by its
        // identifier, flags, wrapped key, and optional PBKDF2 parameters.
        let malformed = || refuse!("SEP software APFS key envelope has an unsupported layout");
        let (outer, end) = element(bytes, 0x30)?;
        let (version, outer) = element(outer, 0x80)?;
        let (checksum, outer) = element(outer, 0x81)?;
        let (salt, outer) = element(outer, 0x82)?;
        let (body, tail) = element(outer, 0xa3)?;
        if !end.is_empty() || !tail.is_empty() || version.len() != 1 || salt.len() != 8 {
            return Err(malformed());
        }
        let mut digest = Sha256::new();
        digest.update(COOKIE);
        digest.update(salt);
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&digest.finalize()).expect("HMAC key");
        mac.update(outer);
        mac.verify_slice(checksum)
            .map_err(|_| refuse!("SEP software APFS key envelope checksum failed"))?;

        let (version, body) = element(body, 0x80)?;
        let (id, body) = element(body, 0x81)?;
        let (info, body) = element(body, 0x82)?;
        let (wrapped, tail) = element(body, 0x83)?;
        if version.len() != 1 || info.len() != 8 || info[..4] != [0; 4] {
            return Err(malformed());
        }
        let password = if tail.is_empty() {
            None
        } else {
            let (rounds, rest) = element(tail, 0x84)?;
            let (salt, end) = element(rest, 0x85)?;
            let [first, ..] = rounds else {
                return Err(malformed());
            };
            if rounds.len() > 4 || first & 0x80 != 0 || !end.is_empty() {
                return Err(malformed());
            }
            let mut value = [0u8; 4];
            value[4 - rounds.len()..].copy_from_slice(rounds);
            let iterations = u32::from_be_bytes(value);
            if !(1..=MAX_ITERATIONS).contains(&iterations) {
                return Err(refuse!(
                    "SEP software APFS password iteration count is unsupported"
                ));
            }
            Some(PasswordParameters {
                iterations,
                salt: salt.try_into().map_err(|_| malformed())?,
            })
        };
        Ok(Self {
            id: id.try_into().map_err(|_| malformed())?,
            wrapped: wrapped.try_into().map_err(|_| malformed())?,
            password,
        })
    }

    pub fn is_kek(&self) -> bool {
        self.password.is_some()
    }
}

pub(in crate::sep::keystore) struct Pending {
    derivation: Derivation,
    kek: [u8; WRAPPED_BYTES],
    vek: [u8; WRAPPED_BYTES],
    recovery_record: bool,
    pub(super) volume: [u8; 16],
    pub(super) identity: [u8; 32],
    pub(super) variant: u32,
}

impl Pending {
    pub(super) fn new(secret: &[u8], kek: &[u8], vek: &[u8], variant: u32) -> Result<Self> {
        if secret.is_empty() {
            return Err(PASSPHRASE_REQUIRED.into());
        }
        let identity = Sha256::digest(vek).into();
        let kek = Envelope::parse(kek)?;
        let vek = Envelope::parse(vek)?;
        let password = kek
            .password
            .ok_or(refuse!("SEP software APFS KEK has no password parameters"))?;
        if vek.is_kek() {
            return Err(refuse!(
                "SEP software APFS VEK contains password parameters"
            ));
        }
        Ok(Self {
            // AppleKeyStore supplies a byte count to PBKDF2. Every byte in
            // the IPC field counts, including a zero at the end.
            derivation: Derivation::new(secret, &password.salt, password.iterations),
            kek: kek.wrapped,
            vek: vek.wrapped,
            recovery_record: kek.id == PERSONAL_RECOVERY,
            volume: vek.id,
            identity,
            variant,
        })
    }

    pub(super) fn step(&mut self) -> Option<Result<Zeroizing<[u8; 32]>>> {
        if !self.derivation.step(super::super::keybag::SLICE) {
            return None;
        }
        let kek = match unwrap(self.derivation.key(), &self.kek) {
            Some(kek) => kek,
            None => {
                let reason = if self.recovery_record {
                    RECOVERY_PASSPHRASE_MISMATCH
                } else {
                    USER_PASSPHRASE_MISMATCH
                };
                return Some(Err(reason.into()));
            }
        };
        Some(unwrap(&kek, &self.vek).ok_or(refuse!(
            "SEP software APFS user key was verified but could not unwrap the volume key"
        )))
    }
}

/// RFC 3394 AES-256 key unwrap, with its integrity value checked before any
/// part of the key is returned.
fn unwrap(key: &[u8; 32], wrapped: &[u8; WRAPPED_BYTES]) -> Option<Zeroizing<[u8; 32]>> {
    let cipher = Aes256::new(key.into());
    let mut work = Zeroizing::new(*wrapped);
    let mut block = Zeroizing::new(Block::<Aes256>::default());
    for round in (0..6).rev() {
        for slot in (1..=4).rev() {
            let t = (4u64 * round + slot as u64).to_be_bytes();
            for (i, byte) in t.into_iter().enumerate() {
                block[i] = work[i] ^ byte;
            }
            block[8..].copy_from_slice(&work[slot * 8..(slot + 1) * 8]);
            cipher.decrypt_block(&mut block);
            work[..8].copy_from_slice(&block[..8]);
            work[slot * 8..(slot + 1) * 8].copy_from_slice(&block[8..]);
        }
    }
    let integrity = u64::from_be_bytes(work[..8].try_into().expect("key-wrap integrity value"));
    if integrity != 0xa6a6_a6a6_a6a6_a6a6 {
        return None;
    }
    Some(Zeroizing::new(
        work[8..].try_into().expect("unwrapped AES key"),
    ))
}
