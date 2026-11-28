//! Volume systems (MBR with its EBR chain, and GPT) as a `forensic-rs` [`FormatFactory`].
//!
//! [`VolumeSystemFactory`] probes a disk -- a raw image, or the `media` file an image-format
//! factory mounts -- and mounts a [`VolumeSystemFs`] with one file per partition (`p1`, `p2`,
//! ...). Each file is a window onto the disk flagged `FileAttributes::VOLUME`, so a filesystem
//! factory probes it next and `ContainerFs` walks straight through:
//! `case.001/media/p2/Windows/System32/config/SYSTEM`.
//!
//! Soundness rules this crate follows:
//!
//! * A damaged table still mounts. CRC mismatches, a missing primary or backup GPT, a broken
//!   EBR chain, overlapping partitions and partitions past the end of the media are recorded
//!   (`vsys.anomalies`, `vsys.truncated`) and every volume that can still be located is
//!   exposed. The damage is evidence; refusing the disk would hide it.
//! * Nothing outside a partition is lost: [`Unallocated`] exposes every byte range that belongs
//!   to no partition and holds no table.
//! * Partitions are views ([`HopCost::View`]): nothing is copied, any number of workers read
//!   concurrently, and [`MediaMap`] maps a byte back to its offset on the disk.
//! * A volume boot record (FAT, NTFS, exFAT) is never mistaken for a partition table, although
//!   it carries the same `0x55AA` signature.

use std::io::SeekFrom;
use std::sync::Arc;

use forensic_rs::prelude::*;

mod crc32;
pub mod fs;
pub mod gpt;
pub mod mbr;
pub mod table;
pub mod types;

#[doc(hidden)]
pub mod fixtures;

pub use fs::VolumeSystemFs;
pub use table::{Guid, Partition, PartitionKind, Scheme, TableAnomaly, VolumeTable};

/// Probes for and mounts MBR/GPT volume systems. See the crate docs.
#[derive(Debug, Default, Clone, Copy)]
pub struct VolumeSystemFactory;

impl VolumeSystemFactory {
    pub fn new() -> Self {
        Self
    }
}

/// Parses whichever volume system `media` carries: GPT when a header is at LBA 1 (512- or
/// 4096-byte sectors), GPT from its backup header when only the protective MBR survives, MBR
/// otherwise.
pub fn read_table(media: &dyn ReadAt, max_entries: u64) -> ForensicResult<VolumeTable> {
    if let Some(sector_size) = gpt::find_sector_size(media) {
        return gpt::parse(media, sector_size, max_entries);
    }
    let mut sector = [0u8; 512];
    media.read_exact_at(0, &mut sector)?;
    if mbr::looks_like_mbr(&sector) && mbr::is_protective(&sector) {
        return gpt::parse(media, mbr::SECTOR as u32, max_entries);
    }
    mbr::parse(media, max_entries)
}

fn read_at(file: &mut dyn VirtualFile, offset: u64, buf: &mut [u8]) -> bool {
    file.seek(SeekFrom::Start(offset)).is_ok() && file.read_exact(buf).is_ok()
}

fn sniff(file: &mut dyn VirtualFile, max_entries: u64) -> ProbeScore {
    let mut sector0 = [0u8; 512];
    if !read_at(file, 0, &mut sector0) {
        return ProbeScore::No;
    }
    for sector_size in gpt::SECTOR_SIZES {
        let mut header = vec![0u8; sector_size as usize];
        if read_at(file, u64::from(sector_size), &mut header) && header.starts_with(gpt::SIGNATURE)
        {
            return if gpt::parse_header(&header, max_entries).is_ok() {
                ProbeScore::Exact
            } else {
                ProbeScore::Strong
            };
        }
    }
    if mbr::looks_like_mbr(&sector0) {
        ProbeScore::Strong
    } else {
        ProbeScore::No
    }
}

impl FormatFactory for VolumeSystemFactory {
    fn version(&self) -> &str {
        env!("CARGO_PKG_VERSION")
    }

    fn name(&self) -> &'static str {
        "vsys"
    }

    fn yields(&self) -> MountKind {
        MountKind::FileSystem
    }

    fn probe(
        &self,
        file: &mut dyn VirtualFile,
        ctx: &MountContext<'_>,
    ) -> ForensicResult<ProbeScore> {
        let start = file.stream_position()?;
        let score = sniff(file, ctx.limits().max_entries_per_container);
        file.seek(SeekFrom::Start(start))?;
        Ok(score)
    }

    fn mount(&self, file: Box<dyn VirtualFile>, ctx: &MountContext<'_>) -> ForensicResult<Mounted> {
        let media = into_read_at(file)?;
        let table = read_table(media.as_ref(), ctx.limits().max_entries_per_container)?;
        Ok(Mounted::FileSystem(Arc::new(VolumeSystemFs::new(
            media,
            table,
            ctx.locator().clone(),
            ctx.fs().source(),
        ))))
    }

    /// Single-file raw images. The `media` file an image-format factory produces, and a
    /// partition inside another volume system, need no extension: they are reached through
    /// `FileAttributes::VOLUME`.
    fn extensions(&self) -> &[&'static str] {
        &["dd", "img", "raw"]
    }

    fn hop_cost(&self) -> HopCost {
        HopCost::View
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::{
        gpt_disk, mbr_disk, Extended, GptPart, Logical, MbrPart, BASIC_DATA, LINUX_FS,
    };
    use forensic_rs::prelude::testing::InMemoryVirtualFileSystem;

    fn mount(disk: Vec<u8>) -> ForensicResult<Arc<dyn FileSystem>> {
        let fs: Arc<dyn FileSystem> =
            Arc::new(InMemoryVirtualFileSystem::new().with_file("disk.raw", disk));
        let locator =
            EvidenceLocator::root().push(LocatorSegment::Path(FPathBuf::from("disk.raw")));
        let resolver = MountResolver::builder()
            .factory(Arc::new(VolumeSystemFactory))
            .build();
        let file = fs.open(FPath::new("disk.raw"))?;
        let mounted = resolver.resolve(&fs, &locator, file, None, &CancellationToken::default())?;
        Ok(Arc::clone(mounted.as_file_system().unwrap()))
    }

    fn attr(fs: &Arc<dyn FileSystem>, path: &str, key: &str) -> Option<Field> {
        fs.as_attributes()
            .unwrap()
            .attributes(FPath::new(path))
            .unwrap()
            .get(key)
            .cloned()
    }

    fn names(fs: &Arc<dyn FileSystem>) -> Vec<String> {
        fs.read_dir(FPath::new(""))
            .unwrap()
            .map(|e| e.unwrap().path.as_str().to_string())
            .collect()
    }

    fn gpt_two_parts(sector_size: u32) -> Vec<u8> {
        gpt_disk(
            sector_size,
            256,
            &[
                GptPart {
                    type_guid: BASIC_DATA,
                    first_lba: 40,
                    last_lba: 99,
                    name: "Data",
                },
                GptPart {
                    type_guid: LINUX_FS,
                    first_lba: 120,
                    last_lba: 199,
                    name: "root",
                },
            ],
        )
    }

    #[test]
    fn gpt_partitions_are_files_with_their_bytes() {
        let mut disk = gpt_two_parts(512);
        disk[40 * 512..40 * 512 + 5].copy_from_slice(b"HELLO");
        let fs = mount(disk).unwrap();
        assert_eq!(names(&fs), ["p1", "p2"]);
        let p1 = fs.read_all(FPath::new("p1")).unwrap();
        assert_eq!(p1.len(), 60 * 512);
        assert_eq!(&p1[..5], b"HELLO");
        assert!(fs
            .metadata(FPath::new("p2"))
            .unwrap()
            .attributes
            .contains(FileAttributes::VOLUME));
        assert_eq!(
            attr(&fs, "", "vsys.scheme"),
            Some(Field::Text(Text::Borrowed("gpt")))
        );
        assert_eq!(
            attr(&fs, "p1", "vsys.gpt.name"),
            Some(Field::Text(Text::Borrowed("Data")))
        );
        assert_eq!(
            attr(&fs, "p1", "vsys.type_name"),
            Some(Field::Text(Text::Borrowed("Microsoft Basic Data")))
        );
        assert_eq!(attr(&fs, "", "vsys.anomalies"), None);
    }

    #[test]
    fn gpt_on_4k_sectors_is_found_at_lba_1() {
        let fs = mount(gpt_two_parts(4096)).unwrap();
        assert_eq!(attr(&fs, "", "vsys.sector_size"), Some(Field::U64(4096)));
        assert_eq!(fs.metadata(FPath::new("p2")).unwrap().size, 80 * 4096);
    }

    #[test]
    fn a_destroyed_primary_gpt_falls_back_to_the_backup_and_says_so() {
        let mut disk = gpt_two_parts(512);
        disk[512..1024].fill(0);
        let fs = mount(disk).unwrap();
        assert_eq!(names(&fs), ["p1", "p2"]);
        let anomalies = attr(&fs, "", "vsys.anomalies").unwrap();
        assert_eq!(
            anomalies,
            Field::Array(vec![Text::Borrowed("primary_gpt_invalid")])
        );
    }

    #[test]
    fn an_edited_entry_array_still_mounts_with_a_crc_anomaly() {
        let mut disk = gpt_two_parts(512);
        // Rename p1 in the primary array without fixing its CRC.
        disk[2 * 512 + 56] = b'X';
        let fs = mount(disk).unwrap();
        assert_eq!(
            attr(&fs, "p1", "vsys.gpt.name"),
            Some(Field::Text(Text::Borrowed("Xata")))
        );
        let Some(Field::Array(anomalies)) = attr(&fs, "", "vsys.anomalies") else {
            panic!("expected anomalies")
        };
        assert!(anomalies.contains(&Text::Borrowed("gpt_entries_crc_mismatch")));
    }

    #[test]
    fn a_truncated_gpt_image_reports_the_missing_backup_and_the_cut_partition() {
        let mut disk = gpt_two_parts(512);
        disk.truncate(150 * 512);
        let fs = mount(disk).unwrap();
        assert_eq!(attr(&fs, "p2", "vsys.truncated"), Some(Field::U64(1)));
        assert_eq!(fs.read_all(FPath::new("p2")).unwrap().len(), 30 * 512);
        let Some(Field::Array(anomalies)) = attr(&fs, "", "vsys.anomalies") else {
            panic!("expected anomalies")
        };
        assert!(anomalies.contains(&Text::Borrowed("backup_gpt_invalid")));
        assert!(anomalies.contains(&Text::Borrowed("past_end_of_media:p2")));
    }

    fn mbr_with_logicals() -> Vec<u8> {
        mbr_disk(
            400,
            &[
                MbrPart {
                    slot: 0,
                    type_id: 0x07,
                    bootable: true,
                    lba_start: 2,
                    sectors: 98,
                },
                MbrPart {
                    slot: 2,
                    type_id: 0x83,
                    bootable: false,
                    lba_start: 300,
                    sectors: 50,
                },
            ],
            Some(Extended {
                slot: 1,
                start_lba: 100,
                sectors: 200,
                logicals: vec![
                    Logical {
                        ebr_lba: 100,
                        start_lba: 101,
                        sectors: 49,
                        type_id: 0x0B,
                    },
                    Logical {
                        ebr_lba: 150,
                        start_lba: 160,
                        sectors: 100,
                        type_id: 0x83,
                    },
                ],
            }),
        )
    }

    #[test]
    fn mbr_primaries_keep_their_slot_and_logicals_follow_the_ebr_chain() {
        let fs = mount(mbr_with_logicals()).unwrap();
        assert_eq!(names(&fs), ["p1", "p3", "p5", "p6"]);
        assert_eq!(attr(&fs, "p1", "vsys.mbr.bootable"), Some(Field::U64(1)));
        assert_eq!(attr(&fs, "p5", "vsys.offset"), Some(Field::U64(101 * 512)));
        assert_eq!(attr(&fs, "p6", "vsys.offset"), Some(Field::U64(160 * 512)));
        assert_eq!(attr(&fs, "p6", "vsys.mbr.logical"), Some(Field::U64(1)));
        assert_eq!(attr(&fs, "", "vsys.anomalies"), None);
    }

    #[test]
    fn unallocated_covers_gaps_but_not_partitions_or_ebrs() {
        let fs = mount(mbr_with_logicals()).unwrap();
        let gaps: Vec<(u64, u64)> = fs
            .as_unallocated()
            .unwrap()
            .unallocated_regions()
            .unwrap()
            .iter()
            .map(|r| (r.offset / 512, r.length / 512))
            .collect();
        // Sector 1 (before p1), 151..160 (between the second EBR and p6), 260..300 (between
        // p6 and p3), 350..400 (tail).
        assert_eq!(gaps, vec![(1, 1), (151, 9), (260, 40), (350, 50)]);
    }

    #[test]
    fn a_looping_ebr_chain_stops_with_an_anomaly() {
        let mut disk = mbr_with_logicals();
        // Make the second EBR (LBA 150) link to itself: its link entry points 50 sectors past
        // the extended partition's start at LBA 100.
        let link = 150 * 512 + 446 + 16;
        disk[link + 4] = 0x05;
        disk[link + 8..link + 12].copy_from_slice(&50u32.to_le_bytes());
        disk[link + 12..link + 16].copy_from_slice(&1u32.to_le_bytes());
        let fs = mount(disk).unwrap();
        assert_eq!(names(&fs), ["p1", "p3", "p5", "p6"]);
        assert_eq!(
            attr(&fs, "", "vsys.anomalies"),
            Some(Field::Array(vec![Text::Borrowed("ebr_chain_broken:150")]))
        );
    }

    #[test]
    fn media_offsets_map_to_disk_offsets() {
        let fs = mount(gpt_two_parts(512)).unwrap();
        let at = fs
            .as_media_map()
            .unwrap()
            .to_parent(FPath::new("p2"), 10)
            .unwrap()
            .unwrap();
        assert_eq!(at.offset, 120 * 512 + 10);
        assert_eq!(
            fs.as_media_map()
                .unwrap()
                .to_parent(FPath::new("p2"), 80 * 512)
                .unwrap(),
            None
        );
    }

    fn probe(bytes: Vec<u8>) -> ProbeScore {
        let fs: Arc<dyn FileSystem> =
            Arc::new(InMemoryVirtualFileSystem::new().with_file("x", bytes));
        let locator = EvidenceLocator::root().push(LocatorSegment::Path(FPathBuf::from("x")));
        let mut file = fs.open(FPath::new("x")).unwrap();
        file.seek(SeekFrom::Start(7)).unwrap();
        let limits = Limits::default();
        let spill = MemorySpillStore::default();
        let cancel = CancellationToken::default();
        let ctx = MountContext::new(&fs, &locator, &limits, 1, &spill, None, &cancel);
        let score = VolumeSystemFactory.probe(file.as_mut(), &ctx).unwrap();
        assert_eq!(
            file.stream_position().unwrap(),
            7,
            "probe must restore the position"
        );
        score
    }

    #[test]
    fn probe_ranks_verified_gpt_over_mbr_and_rejects_boot_sectors() {
        assert_eq!(probe(gpt_two_parts(512)), ProbeScore::Exact);
        assert_eq!(probe(mbr_with_logicals()), ProbeScore::Strong);

        // An NTFS volume boot record: 0x55AA, and boot code where a table would be.
        let mut vbr = vec![0u8; 4096];
        vbr[3..11].copy_from_slice(b"NTFS    ");
        vbr[446] = 0x80;
        vbr[450] = 0x07;
        vbr[454..458].copy_from_slice(&1u32.to_le_bytes());
        vbr[458..462].copy_from_slice(&1u32.to_le_bytes());
        vbr[510] = 0x55;
        vbr[511] = 0xAA;
        assert_eq!(probe(vbr), ProbeScore::No);

        assert_eq!(probe(vec![0u8; 4096]), ProbeScore::No);
        assert_eq!(probe(vec![0u8; 100]), ProbeScore::No);
    }

    #[test]
    fn garbage_never_panics() {
        let mut state = 0x2545_F491_4F6C_DD1Du64;
        for _ in 0..200 {
            let mut disk = gpt_two_parts(512);
            for _ in 0..16 {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                let at = (state as usize) % 4096;
                disk[at] = (state >> 32) as u8;
            }
            let _ = mount(disk);
        }
    }
}
