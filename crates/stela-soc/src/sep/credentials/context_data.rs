//! ACM context data and its authenticated transport, separate from credentials. The 26B123 reference
//! uses `LibSer_StorageSetData_Deserialize` (0xfffffe0009268e6c) and
//! `LibSer_StorageGetData_Deserialize` (0xfffffe000926934c). A get packs the
//! type and property into one word followed by a size-only byte. A write
//! has the type, length and bytes. Both end with serialized parameters.
use super::super::Entropy;
use super::acm::{BAD_PARAMETER, Failure, HANDLE_BYTES, Handle};
use aes_gcm::{
    AesGcm, Nonce,
    aead::{Aead, KeyInit, consts::U16},
    aes::Aes256,
};
use alloc::vec::Vec;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

pub(super) const DENIED: i32 = -1;
/// The write-only passphrase slot used by an authenticated configuration
/// change. The 26B123 storage table gives 5 and 7 the same transport codec.
pub(super) const CONFIGURATION_PASSPHRASE_SLOT: u32 = 5;
pub(super) const PASSPHRASE_SLOT: u32 = 7;
pub(super) const TRANSPORT_SEED: u32 = 13;
/// `_getDataPropertyAddress`: the slot's last write time in milliseconds.
pub(super) const PROPERTY_TIMESTAMP: u16 = 1;
const TRANSPORT_VERSION_PARAMETER: u32 = 14;
const TRANSPORT_VERSION: u8 = 2;
const SEED_BYTES: usize = 32;
const NONCE_BYTES: usize = 16;
const TAG_BYTES: usize = 16;
const TRANSPORT_OVERHEAD: usize = 1 + NONCE_BYTES + TAG_BYTES;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Parameters {
    Plain,
    /// An explicit unencrypted transport version.
    VersionZero,
    Encrypted,
    Unsupported,
}

impl Parameters {
    fn decode(bytes: &[u8]) -> Result<Self, i32> {
        match bytes {
            [] | [0, 0, 0, 0] => Ok(Self::Plain),
            [header @ .., version] if header.len() == 12 => {
                // The only modeled parameter is a one-byte transport version.
                let fields = |offset| {
                    u32::from_le_bytes(
                        header[offset..offset + 4]
                            .try_into()
                            .expect("parameter word"),
                    )
                };
                if fields(0) == 1 && fields(4) == TRANSPORT_VERSION_PARAMETER && fields(8) == 1 {
                    return Ok(match *version {
                        0 => Self::VersionZero,
                        TRANSPORT_VERSION => Self::Encrypted,
                        _ => Self::Unsupported,
                    });
                }
                Ok(Self::Unsupported)
            }
            [_, _, _, _, ..] => Ok(Self::Unsupported),
            _ => Err(BAD_PARAMETER),
        }
    }
}

pub(super) enum Operation<'a> {
    Get { property: u16, size_only: bool },
    Set(&'a [u8]),
}

pub(super) struct Request<'a> {
    pub handle: Handle,
    pub kind: u32,
    pub operation: Operation<'a>,
    pub parameters: Parameters,
}

impl<'a> Request<'a> {
    pub fn decode(set: bool, input: &'a [u8]) -> Result<Self, i32> {
        let (handle, tail) = input.split_at_checked(HANDLE_BYTES).ok_or(BAD_PARAMETER)?;
        let (word, tail) = tail.split_at_checked(4).ok_or(BAD_PARAMETER)?;
        let word = u32::from_le_bytes(word.try_into().expect("four bytes"));
        let (kind, operation, parameters) = if set {
            let (length, tail) = tail.split_at_checked(4).ok_or(BAD_PARAMETER)?;
            let length = u32::from_le_bytes(length.try_into().expect("four bytes"));
            let (bytes, parameters) = tail
                .split_at_checked(length as usize)
                .ok_or(BAD_PARAMETER)?;
            (word, Operation::Set(bytes), parameters)
        } else {
            let (&size_only, parameters) = tail.split_first().ok_or(BAD_PARAMETER)?;
            let operation = Operation::Get {
                property: (word >> 16) as u16,
                size_only: size_only != 0,
            };
            (word & 0xffff, operation, parameters)
        };
        Ok(Self {
            handle: handle.try_into().expect("context handle"),
            kind,
            operation,
            parameters: Parameters::decode(parameters)?,
        })
    }
}

#[derive(Clone, Copy)]
pub(super) enum Access {
    Allowed,
    Denied,
    Unmodeled,
}

#[derive(Clone, Copy)]
pub(super) struct Slot {
    pub read: Access,
    pub write: Access,
    pub maximum: usize,
    pub exclusive: bool,
}

/// `__storageSlots` (0xfffffe000cab18c8). The two masks admit all AP
/// callers, no AP callers, or a subset that requires caller permissions
/// beyond this model. Flag 0x1 supplies a buffer shared between contexts
/// with one owner. Writing it replaces the previous owner's value.
pub(super) fn slot(kind: u32) -> Result<Slot, i32> {
    use Access::{Allowed, Denied, Unmodeled};
    let (read, write, maximum, exclusive) = match kind {
        1 | 3 => (Allowed, Allowed, 0xe00, true),
        CONFIGURATION_PASSPHRASE_SLOT => (Denied, Allowed, 0x100, false),
        PASSPHRASE_SLOT => (Allowed, Allowed, 0x100, false),
        9 => (Denied, Unmodeled, 0x14, false),
        10 => (Allowed, Allowed, 0x10, false),
        11 => (Allowed, Allowed, 0xe00, false),
        12 => (Allowed, Denied, 0x100, false),
        TRANSPORT_SEED => (Allowed, Denied, SEED_BYTES, false),
        0 | 2 | 4 | 6 | 8 | 14 => return Err(DENIED),
        15.. => return Err(BAD_PARAMETER),
    };
    Ok(Slot {
        read,
        write,
        maximum,
        exclusive,
    })
}

#[derive(Default)]
pub(super) struct Storage {
    slots: Vec<(u32, Zeroizing<Vec<u8>>)>,
    // A separate random seed per live context serves the same transport role
    // as the reference's seed derived from a private salt and the handle.
    seed: Option<Zeroizing<[u8; SEED_BYTES]>>,
    protected: Option<Zeroizing<Vec<u8>>>,
    protected_configuration: Option<Zeroizing<Vec<u8>>>,
    passphrase_written_at_ms: u64,
}

impl Storage {
    pub fn get(&self, kind: u32) -> &[u8] {
        self.slots
            .iter()
            .find(|(id, _)| *id == kind)
            .map_or(&[], |(_, data)| data.as_slice())
    }

    pub fn set(&mut self, kind: u32, bytes: &[u8], now_ms: u64) {
        self.slots.retain(|(id, _)| *id != kind);
        if !bytes.is_empty() {
            self.slots.push((kind, Zeroizing::new(bytes.to_vec())));
        }
        if kind == PASSPHRASE_SLOT {
            self.passphrase_written_at_ms = if bytes.is_empty() { 0 } else { now_ms };
        }
    }

    pub fn seed(&mut self, size_only: bool, entropy: &mut dyn Entropy) -> Result<Vec<u8>, Failure> {
        if size_only {
            return Ok((SEED_BYTES as u32).to_le_bytes().to_vec());
        }
        if self.seed.is_none() {
            let mut seed = Zeroizing::new([0; SEED_BYTES]);
            entropy.fill(seed.as_mut()).map_err(Failure::Unmodeled)?;
            self.seed = Some(seed);
        }
        Ok(self.seed.as_ref().expect("context has a seed").to_vec())
    }

    pub fn has_protected_data(&self, kind: u32) -> bool {
        match kind {
            PASSPHRASE_SLOT => self.protected.is_some(),
            CONFIGURATION_PASSPHRASE_SLOT => self.protected_configuration.is_some(),
            _ => false,
        }
    }

    pub fn clear_passphrase(&mut self) {
        self.clear_protected(PASSPHRASE_SLOT);
    }

    pub fn passphrase(&self) -> &[u8] {
        self.protected
            .as_deref()
            .map_or_else(|| self.get(PASSPHRASE_SLOT), |bytes| bytes.as_slice())
    }

    pub fn configuration_passphrase(&self) -> &[u8] {
        self.protected_configuration.as_deref().map_or_else(
            || self.get(CONFIGURATION_PASSPHRASE_SLOT),
            |bytes| bytes.as_slice(),
        )
    }

    pub fn clear_protected(&mut self, kind: u32) {
        match kind {
            PASSPHRASE_SLOT => self.protected = None,
            CONFIGURATION_PASSPHRASE_SLOT => self.protected_configuration = None,
            _ => return,
        }
        self.set(kind, &[], 0);
    }

    pub fn passphrase_timestamp(&self, size_only: bool) -> Vec<u8> {
        if size_only {
            8u32.to_le_bytes().to_vec()
        } else {
            self.passphrase_written_at_ms.to_le_bytes().to_vec()
        }
    }

    pub fn read_encrypted(
        &self,
        handle: &Handle,
        size_only: bool,
        entropy: &mut dyn Entropy,
    ) -> Result<Vec<u8>, Failure> {
        let clear = self.passphrase();
        if clear.is_empty() {
            return Ok(if size_only {
                0u32.to_le_bytes().to_vec()
            } else {
                Vec::new()
            });
        }
        if size_only {
            return Ok(((clear.len() + TRANSPORT_OVERHEAD) as u32)
                .to_le_bytes()
                .to_vec());
        }
        let seed = self.seed.as_deref().ok_or(DENIED)?;
        let mut nonce = [0; NONCE_BYTES];
        entropy.fill(&mut nonce).map_err(Failure::Unmodeled)?;
        seal(handle, seed, nonce, clear).map_err(Failure::Acm)
    }

    pub fn write_encrypted(
        &mut self,
        handle: &Handle,
        kind: u32,
        bytes: &[u8],
        maximum: usize,
        now_ms: u64,
    ) -> Result<(), i32> {
        if bytes.is_empty() {
            self.clear_protected(kind);
            return Ok(());
        }
        if bytes[0] != TRANSPORT_VERSION
            || bytes.len() <= TRANSPORT_OVERHEAD
            || bytes.len() - TRANSPORT_OVERHEAD > maximum
        {
            return Err(BAD_PARAMETER);
        }
        let seed = self.seed.as_deref().ok_or(DENIED)?;
        let nonce: [u8; NONCE_BYTES] = bytes[1..1 + NONCE_BYTES]
            .try_into()
            .expect("encrypted envelope was bounded");
        let clear = cipher(handle, seed)
            .decrypt(&Nonce::from(nonce), &bytes[1 + NONCE_BYTES..])
            .map_err(|_| DENIED)?;
        // Leave the previous value available if authentication of a new one fails.
        self.set(kind, &[], 0);
        match kind {
            PASSPHRASE_SLOT => {
                self.protected = Some(Zeroizing::new(clear));
                self.passphrase_written_at_ms = now_ms;
            }
            CONFIGURATION_PASSPHRASE_SLOT => {
                self.protected_configuration = Some(Zeroizing::new(clear));
            }
            _ => return Err(BAD_PARAMETER),
        }
        Ok(())
    }
}

// Transport v2 uses HKDF-SHA256 and AES-256-GCM. Its one-byte version and
// 16-byte nonce precede the ciphertext, with the authentication tag last.
fn cipher(handle: &Handle, seed: &[u8; SEED_BYTES]) -> AesGcm<Aes256, U16> {
    let mut extract = <Hmac<Sha256> as Mac>::new_from_slice(handle).expect("HMAC key");
    extract.update(seed);
    let prk: Zeroizing<[u8; SEED_BYTES]> = Zeroizing::new(extract.finalize().into_bytes().into());
    let mut expand = <Hmac<Sha256> as Mac>::new_from_slice(prk.as_ref()).expect("HMAC key");
    expand.update(b"acm_transport");
    expand.update(&[1]);
    let key: Zeroizing<[u8; SEED_BYTES]> = Zeroizing::new(expand.finalize().into_bytes().into());
    AesGcm::new_from_slice(key.as_ref()).expect("AES-256 key")
}

fn seal(
    handle: &Handle,
    seed: &[u8; SEED_BYTES],
    nonce: [u8; NONCE_BYTES],
    clear: &[u8],
) -> Result<Vec<u8>, i32> {
    let encrypted = cipher(handle, seed)
        .encrypt(&Nonce::from(nonce), clear)
        .map_err(|_| DENIED)?;
    let mut output = Vec::with_capacity(1 + NONCE_BYTES + encrypted.len());
    output.push(TRANSPORT_VERSION);
    output.extend_from_slice(&nonce);
    output.extend_from_slice(&encrypted);
    Ok(output)
}
