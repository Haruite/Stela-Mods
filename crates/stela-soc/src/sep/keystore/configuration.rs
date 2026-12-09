//! The Lock Screen grace period through Apple's get/set configuration
//! interface. Values are bound to the authenticated user keybag's UUID.
use super::dictionary;
use crate::Result;
use crate::sep::{
    credentials::Handle,
    store::{Backend, Head, Volatile},
};
use alloc::{boxed::Box, collections::BTreeMap, vec::Vec};
use hmac::{Hmac, Mac};
use stela_contracts::refuse;
use stela_crypto::Sha256;
use zeroize::Zeroizing;

const DOMAIN: &[u8] = b"Stela SEP Lock Screen configuration v1\0";
const UUID_BYTES: usize = 16;
const ENTRY_BYTES: usize = UUID_BYTES + 8;
const MAC_BYTES: usize = 32;
const MAX_USERS: usize = 256;

pub(super) enum Secret<'a> {
    Password(&'a [u8]),
    Context(Handle),
}

pub(super) struct Change<'a> {
    pub period: i64,
    pub secret: Secret<'a>,
}

impl<'a> Change<'a> {
    pub fn parse(encoded: &'a [u8]) -> Result<Self> {
        let (mut pairs, end) = dictionary::element(encoded, 0x31)?;
        if !end.is_empty() {
            return Err(refuse!("SEP configuration has data after the dictionary"));
        }
        let mut period = None;
        let mut secret = None;
        while !pairs.is_empty() {
            let (pair, rest) = dictionary::element(pairs, 0x30)?;
            pairs = rest;
            let (key, value) = dictionary::element(pair, 12)?;
            let tail = match key {
                b"gp" if period.is_none() => {
                    let (bytes, tail) = dictionary::element(value, 2)?;
                    let [first, ..] = bytes else {
                        return Err(refuse!("SEP grace period has no integer value"));
                    };
                    if bytes.len() > 8 {
                        return Err(refuse!("SEP grace period exceeds an i64"));
                    }
                    let mut integer = [if first & 0x80 == 0 { 0 } else { 0xff }; 8];
                    integer[8 - bytes.len()..].copy_from_slice(bytes);
                    period = Some(i64::from_be_bytes(integer));
                    tail
                }
                b"acmh" | b"p" if secret.is_none() => {
                    let (bytes, tail) = dictionary::element(value, 4)?;
                    secret = Some(if key == b"acmh" {
                        Secret::Context(bytes.try_into().map_err(|_| {
                            refuse!("SEP configuration ACM handle has the wrong size")
                        })?)
                    } else {
                        Secret::Password(bytes)
                    });
                    tail
                }
                _ => {
                    return Err(refuse!(
                        "SEP configuration field is unsupported or repeated"
                    ));
                }
            };
            if !tail.is_empty() {
                return Err(refuse!("SEP configuration field has trailing data"));
            }
        }
        let period = period.ok_or(refuse!("SEP configuration omits the grace period"))?;
        let secret = secret.ok_or(refuse!("SEP configuration omits the user's password"))?;
        Ok(Self { period, secret })
    }
}

pub(super) struct Periods {
    backend: Box<dyn Backend>,
    key: Zeroizing<[u8; MAC_BYTES]>,
    generation: u64,
    periods: BTreeMap<[u8; UUID_BYTES], i64>,
    writable: bool,
}

impl Periods {
    pub fn new(root: &[u8; MAC_BYTES]) -> Self {
        let mut mac = Hmac::<Sha256>::new_from_slice(root).expect("HMAC key");
        mac.update(DOMAIN);
        Self {
            backend: Box::new(Volatile::default()),
            key: Zeroizing::new(mac.finalize().into_bytes().into()),
            generation: 0,
            periods: BTreeMap::new(),
            writable: true,
        }
    }

    pub fn attach(&mut self, backend: Result<Box<dyn Backend>>) -> Result<()> {
        // A damaged durable record must not be replaced from volatile defaults.
        self.writable = false;
        let mut backend = backend?;
        if let Some(head) = backend.load()? {
            self.periods = self.decode(&head)?;
            self.generation = head.generation;
        }
        self.backend = backend;
        self.writable = true;
        Ok(())
    }

    pub fn get(&self, uuid: &[u8; UUID_BYTES]) -> i64 {
        self.periods.get(uuid).copied().unwrap_or_default()
    }

    pub fn set(&mut self, uuid: [u8; UUID_BYTES], period: i64) -> Result<()> {
        if !self.writable {
            return Err(refuse!(
                "SEP Lock Screen configuration store is unavailable"
            ));
        }
        if self.get(&uuid) == period {
            return Ok(());
        }
        let mut periods = self.periods.clone();
        if period == 0 {
            periods.remove(&uuid);
        } else {
            periods.insert(uuid, period);
        }
        if periods.len() > MAX_USERS {
            return Err(refuse!("SEP Lock Screen configuration store is full"));
        }
        let generation = self.generation.checked_add(1).ok_or(refuse!(
            "SEP Lock Screen configuration generation is exhausted"
        ))?;
        let mut record = Vec::with_capacity(periods.len() * ENTRY_BYTES + MAC_BYTES);
        for (uuid, period) in &periods {
            record.extend_from_slice(uuid);
            record.extend_from_slice(&period.to_le_bytes());
        }
        let checksum = self.mac(generation, &record).finalize().into_bytes();
        record.extend_from_slice(&checksum);
        self.writable = false;
        self.backend
            .commit(self.generation, Head { generation, record })?;
        self.generation = generation;
        self.periods = periods;
        self.writable = true;
        Ok(())
    }

    fn decode(&self, head: &Head) -> Result<BTreeMap<[u8; UUID_BYTES], i64>> {
        let body_len = head
            .record
            .len()
            .checked_sub(MAC_BYTES)
            .ok_or(refuse!("SEP Lock Screen configuration record is missing"))?;
        let (body, tag) = head.record.split_at(body_len);
        if body.len() > MAX_USERS * ENTRY_BYTES || !body.len().is_multiple_of(ENTRY_BYTES) {
            return Err(refuse!("SEP Lock Screen configuration has invalid length"));
        }
        self.mac(head.generation, body)
            .verify_slice(tag)
            .map_err(|_| refuse!("SEP Lock Screen configuration does not authenticate"))?;
        let mut periods = BTreeMap::new();
        for entry in body.chunks_exact(ENTRY_BYTES) {
            let uuid = entry[..UUID_BYTES].try_into().expect("UUID");
            let period = i64::from_le_bytes(entry[UUID_BYTES..].try_into().expect("period"));
            if periods.insert(uuid, period).is_some() {
                return Err(refuse!("SEP Lock Screen configuration repeats a keybag"));
            }
        }
        Ok(periods)
    }

    fn mac(&self, generation: u64, data: &[u8]) -> Hmac<Sha256> {
        let mut mac = Hmac::<Sha256>::new_from_slice(self.key.as_ref()).expect("HMAC key");
        mac.update(&generation.to_le_bytes());
        mac.update(data);
        mac
    }
}
