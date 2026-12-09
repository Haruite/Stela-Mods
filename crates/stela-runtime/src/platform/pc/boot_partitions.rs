//! Existing file-system partitions of the disk that loaded Stela.
use super::gpt::{self, GptError, Guid, Partition, PartitionDevice, Table};
use alloc::{vec, vec::Vec};
use sha2::{Digest, Sha256};
use stela_drivers::block::{BlockDevice, BlockError, Identity, Window};
use stela_formats::{apfs, payload::gpt as format};

const BASIC_DATA: &str = "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7";
const HFS_PLUS: &str = "48465300-0000-11AA-AA11-00306543ECAC";
const PLATFORM_REQUIRED: u64 = 1;
const MICROSOFT_HIDDEN: u64 = 1 << 62;

/// Open the boot disk's file systems that Stela does not already hold.
/// All the returned disks share the block driver and its queue with Stela.
pub fn open(
    boot: &PartitionDevice<Window>,
    held: &[PartitionDevice<Window>],
    ports: usize,
) -> Result<Vec<Disk>, GptError> {
    if ports == 0 {
        return Ok(Vec::new());
    }
    let disk = boot.device().shared();
    let table = gpt::read(&mut disk.whole())?;
    let mut shared = Vec::new();
    for entry in &table.partitions {
        if entry.unique_guid.is_zero()
            || entry.attributes & PLATFORM_REQUIRED != 0
            || entry.unique_guid == boot.partition().unique_guid
            || held
                .iter()
                .any(|p| p.device().shared().same(disk) && conflicts(p.partition(), entry))
            || table
                .partitions
                .iter()
                .any(|other| !core::ptr::eq(entry, other) && conflicts(entry, other))
        {
            continue;
        }
        let mut partition = PartitionDevice::new(disk.whole(), entry.clone());
        if has_file_system(&mut partition)
            && let Some(device) = Disk::new(partition)
        {
            shared.push(device);
            if shared.len() == ports {
                break;
            }
        }
    }
    Ok(shared)
}

fn conflicts(a: &Partition, b: &Partition) -> bool {
    a.unique_guid == b.unique_guid || (a.first_lba <= b.last_lba && b.first_lba <= a.last_lba)
}

/// Check the type as well as the signature. A recovery partition can contain
/// NTFS or APFS too, and a basic-data partition may have no file system.
fn has_file_system(partition: &mut PartitionDevice<Window>) -> bool {
    let entry = partition.partition();
    let is_apfs = Guid::parse(apfs::PARTITION_TYPE) == Some(entry.type_guid);
    let is_hfs = Guid::parse(HFS_PLUS) == Some(entry.type_guid);
    let is_basic = Guid::parse(BASIC_DATA) == Some(entry.type_guid)
        && entry.attributes & MICROSOFT_HIDDEN == 0;
    if !(is_apfs || is_hfs || is_basic) {
        return false;
    }
    let block_size = partition.identity().block_size as usize;
    let bytes = if is_hfs { 1026usize } else { 512 };
    let mut head = vec![0; bytes.next_multiple_of(block_size)];
    if partition.read(0, &mut head).is_err() {
        return false;
    }
    if is_apfs {
        return &head[32..36] == b"NXSB";
    }
    if is_hfs {
        return matches!(&head[1024..1026], b"H+" | b"HX");
    }
    head[510..512] == [0x55, 0xaa]
        && (matches!(&head[3..11], b"NTFS    " | b"EXFAT   ")
            || matches!(&head[54..62], b"FAT12   " | b"FAT16   ")
            || &head[82..90] == b"FAT32   ")
}

/// A one-partition disk for USB mass storage. The GPT and its padding are
/// synthesized in memory. Only the partition's blocks are backed by the
/// physical disk, so partition-table changes on either side cannot expand it.
pub struct Disk {
    partition: PartitionDevice<Window>,
    identity: Identity,
    start: u64,
    end: u64,
    metadata: Vec<format::Write>,
}

impl Disk {
    fn new(partition: PartitionDevice<Window>) -> Option<Self> {
        let mut identity = partition.identity().clone();
        let mut geometry = gpt::geometry(&identity);
        let start = format::ALIGNMENT / geometry.block_bytes;
        let end = start.checked_add(identity.blocks)?;
        geometry.blocks = end.checked_add(geometry.first_usable() - 1)?;
        let source = partition.partition();
        let disk_id = Sha256::digest(source.unique_guid.0);
        let table = Table {
            disk_guid: Guid::from_entropy(disk_id[..16].try_into().expect("16 bytes")),
            partitions: vec![Partition {
                first_lba: start,
                last_lba: end - 1,
                attributes: 0,
                ..source.clone()
            }],
            slots: Vec::new(),
        };
        let metadata = format::encode(geometry, &table).ok()?;
        identity.blocks = geometry.blocks;
        identity.features.discard = None;
        identity.features.write_zeroes = None;
        identity.features.fua = false;
        Some(Self {
            partition,
            identity,
            start,
            end,
            metadata,
        })
    }

    #[cfg(test)]
    fn partition(&self) -> &Partition {
        self.partition.partition()
    }
}

impl BlockDevice for Disk {
    fn identity(&self) -> &Identity {
        &self.identity
    }

    fn read(&mut self, lba: u64, buffer: &mut [u8]) -> Result<(), BlockError> {
        let end = lba + self.identity.check(lba, buffer.len())?;
        if lba >= self.start && end <= self.end {
            return self.partition.read(lba - self.start, buffer);
        }

        let size = self.identity.block_size as usize;
        buffer.fill(0);
        let first = lba.max(self.start);
        let last = end.min(self.end);
        if first < last {
            self.partition.read(
                first - self.start,
                &mut buffer[(first - lba) as usize * size..(last - lba) as usize * size],
            )?;
        }
        for entry in &self.metadata {
            let first = lba.max(entry.lba);
            let last = end.min(entry.lba + (entry.bytes.len() / size) as u64);
            if first < last {
                buffer[(first - lba) as usize * size..(last - lba) as usize * size]
                    .copy_from_slice(
                        &entry.bytes[(first - entry.lba) as usize * size
                            ..(last - entry.lba) as usize * size],
                    );
            }
        }
        Ok(())
    }

    fn write(&mut self, lba: u64, data: &[u8]) -> Result<(), BlockError> {
        let end = lba + self.identity.check_write(lba, data.len())?;
        if lba < self.start || end > self.end {
            return Err(BlockError::ReadOnly);
        }
        self.partition.write(lba - self.start, data)
    }

    fn flush_cache(&mut self) -> Result<(), BlockError> {
        self.partition.flush()
    }
}

#[cfg(test)]
mod tests;
