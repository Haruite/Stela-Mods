use super::{super::gpt::tests as table, *};
use crate::pc::storage::{Named, open_shared};
use alloc::boxed::Box;

const WINRE: &str = "DE94BBA4-06D1-4D40-A16A-BFD50179D6AC";
const MSR: &str = "E3C9E316-0B5C-4DB8-817D-F92DF00215AE";

fn layout() -> Vec<Partition> {
    use format::Role;
    [
        (Guid::ESP, 34, 49),
        (MSR.parse().unwrap(), 50, 63),
        (BASIC_DATA.parse().unwrap(), 64, 95),
        (WINRE.parse().unwrap(), 96, 111),
        (apfs::PARTITION_TYPE.parse().unwrap(), 112, 143),
        (Role::AppleRegion.type_guid(), 144, 175),
        (BASIC_DATA.parse().unwrap(), 176, 191),
        (BASIC_DATA.parse().unwrap(), 192, 205),
        (BASIC_DATA.parse().unwrap(), 206, 221),
    ]
    .into_iter()
    .enumerate()
    .map(|(index, (kind, first, last))| {
        let guid = alloc::format!("AAAAAAAA-0000-0000-0000-{index:012X}");
        table::partition(kind, &guid, first, last)
    })
    .collect()
}

fn boot(layout: &[Partition], block_size: u32) -> Vec<PartitionDevice<Window>> {
    let mut disk = table::formatted_with_block_size("boot-disk", layout, block_size);
    let mut head = vec![0u8; block_size as usize];
    head[3..11].copy_from_slice(b"NTFS    ");
    head[510..512].copy_from_slice(&[0x55, 0xaa]);
    for index in [0, 1, 2, 3, 7, 8] {
        disk.write(layout[index].first_lba, &head).unwrap();
    }
    head.fill(0);
    head[32..36].copy_from_slice(b"NXSB");
    for index in [4, 5] {
        disk.write(layout[index].first_lba, &head).unwrap();
    }
    let mut devices: Vec<Box<dyn BlockDevice>> = vec![Box::new(disk)];
    let opened = open_shared(
        &mut devices,
        &[
            Named::Host(layout[0].unique_guid),
            Named::Unique(layout[8].unique_guid),
        ],
    )
    .unwrap();
    assert!(devices.is_empty());
    opened
}

#[test]
fn shares_existing_data_file_systems_on_the_boot_disk() {
    let mut layout = layout();
    layout[7].attributes = MICROSOFT_HIDDEN;
    for block_size in [512, 4096] {
        let opened = boot(&layout, block_size);
        let mut disks = open(&opened[0], &opened, 8).unwrap();
        assert_eq!(disks.len(), 2);
        assert_eq!(disks[0].partition(), &layout[2]);
        assert_eq!(disks[1].partition(), &layout[4]);
        assert!(disks.iter().all(|disk| !disk.identity().read_only));
        assert_eq!(open(&opened[0], &opened, 1).unwrap().len(), 1);
        assert!(open(&opened[0], &opened, 0).unwrap().is_empty());

        for disk in &mut disks {
            assert_eq!(disk.identity().block_size, block_size);
            let source = disk.partition().clone();
            let table = gpt::read(disk).unwrap();
            let entry = &table.partitions[0];
            assert_eq!(table.partitions.len(), 1);
            assert_eq!(entry.unique_guid, source.unique_guid);
            assert_eq!(entry.type_guid, source.type_guid);
            assert_eq!(entry.blocks(), source.blocks());
            assert_ne!(table.disk_guid, entry.unique_guid);
        }
    }
}

#[test]
fn writes_reach_only_the_mapped_file_system_even_at_edges() {
    let mut layout = layout();
    layout[7].attributes = PLATFORM_REQUIRED;
    let opened = boot(&layout, 512);
    let mut disks = open(&opened[0], &opened, 8).unwrap();
    let disk = &mut disks[0];
    let mut host = opened[0].device().shared().whole();
    let mut original = [0u8; 35 * 512];
    host.read(63, &mut original).unwrap();

    let mut across_start = [0; 2 * 512];
    disk.read(disk.start - 1, &mut across_start).unwrap();
    assert_eq!(across_start[..512], [0; 512]);
    assert_eq!(across_start[512..], original[512..1024]);
    let mut across_end = [0; 2 * 512];
    disk.read(disk.end - 1, &mut across_end).unwrap();
    assert_eq!(across_end[..512], original[32 * 512..33 * 512]);
    assert_ne!(across_end[512..], original[33 * 512..34 * 512]);
    assert!(matches!(
        disk.write(disk.start - 1, &[1; 1024]),
        Err(BlockError::ReadOnly)
    ));
    assert!(matches!(
        disk.write(disk.end - 1, &[1; 1024]),
        Err(BlockError::ReadOnly)
    ));
    assert!(disk.write(u64::MAX, &[1; 512]).is_err());
    assert!(disk.write(0, &[1; 512]).is_err());
    let mut after = [0u8; 35 * 512];
    host.read(63, &mut after).unwrap();
    assert_eq!(after, original);

    disk.write(disk.start, &[0x31; 512]).unwrap();
    disk.write(disk.end - 1, &[0x73; 512]).unwrap();
    disk.flush().unwrap();
    original[512..1024].fill(0x31);
    original[32 * 512..33 * 512].fill(0x73);
    host.read(63, &mut after).unwrap();
    assert_eq!(after, original);
    assert_eq!(gpt::read(&mut host).unwrap().partitions, layout);
}

#[test]
fn rejects_overlapping_partitions_even_if_the_other_entry_is_reserved() {
    let mut layout = layout();
    layout[1].last_lba = 64;
    layout[7].attributes = MICROSOFT_HIDDEN;
    let opened = boot(&layout, 512);
    let disks = open(&opened[0], &opened, 8).unwrap();
    assert_eq!(disks.len(), 1);
    assert_eq!(disks[0].partition(), &layout[4]);
}
