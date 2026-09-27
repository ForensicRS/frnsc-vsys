//! The parsed, scheme-independent result: which volumes a disk declares, where, and what was
//! wrong with the tables that declared them.

use std::fmt;

use forensic_rs::prelude::*;

/// Which partitioning scheme a disk uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    Mbr,
    Gpt,
}

impl Scheme {
    pub fn as_str(self) -> &'static str {
        match self {
            Scheme::Mbr => "mbr",
            Scheme::Gpt => "gpt",
        }
    }
}

/// A GUID as stored on disk: the first three fields little-endian, the last eight bytes as-is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Guid(pub [u8; 16]);

impl Guid {
    pub fn is_zero(&self) -> bool {
        self.0 == [0; 16]
    }
}

impl fmt::Display for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = &self.0;
        write!(
            f,
            "{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
            u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            u16::from_le_bytes([b[4], b[5]]),
            u16::from_le_bytes([b[6], b[7]]),
            b[8],
            b[9],
            b[10],
            b[11],
            b[12],
            b[13],
            b[14],
            b[15]
        )
    }
}

/// What a table entry says about its volume, beyond where it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PartitionKind {
    Mbr {
        type_id: u8,
        bootable: bool,
        /// A logical partition inside an extended partition, found through the EBR chain.
        logical: bool,
    },
    Gpt {
        type_guid: Guid,
        unique_guid: Guid,
        attributes: u64,
        name: String,
    },
}

/// One volume the disk declares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Partition {
    /// The `N` in its path `pN`. MBR: 1-4 for primary entries by table slot, 5+ for logical
    /// partitions in chain order (the Linux convention). GPT: entry index + 1.
    pub number: u32,
    /// Position in its own table: the MBR slot, the EBR's place in the chain (from 4), or the
    /// GPT entry index. What [`LocatorSegment::Volume::index`] carries.
    pub table_index: u32,
    /// Start in bytes from the start of the disk.
    pub offset: u64,
    /// Length in bytes, as the table declares it -- possibly past the end of a truncated image.
    pub len: u64,
    pub kind: PartitionKind,
}

impl Partition {
    pub fn path_name(&self) -> String {
        format!("p{}", self.number)
    }

    pub fn end(&self) -> u64 {
        self.offset.saturating_add(self.len)
    }

    /// This volume's hop in an [`EvidenceLocator`] chain.
    pub fn segment(&self) -> LocatorSegment {
        LocatorSegment::Volume {
            index: self.table_index,
            offset: self.offset,
            len: self.len,
        }
    }

    /// A well-known name for the partition type, when there is one.
    pub fn type_name(&self) -> Option<&'static str> {
        match &self.kind {
            PartitionKind::Mbr { type_id, .. } => crate::types::mbr_type_name(*type_id),
            PartitionKind::Gpt { type_guid, .. } => crate::types::gpt_type_name(type_guid),
        }
    }
}

/// Something wrong with the tables. None of these stop the disk from being mounted: a damaged
/// partition table is evidence, and every volume that can still be located is still exposed.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TableAnomaly {
    /// The primary GPT header is missing or fails its CRC; the backup was used instead.
    PrimaryGptInvalid,
    /// The backup GPT header is missing or fails its CRC (common in a truncated image, and
    /// also what a wiped or hand-edited disk looks like).
    BackupGptInvalid,
    /// The GPT entry array fails its CRC: entries may have been edited after the table was
    /// written.
    GptEntriesCrcMismatch,
    /// A GPT entry whose last LBA precedes its first; skipped.
    InvertedEntry { table_index: u32 },
    /// Two volumes claim the same bytes.
    Overlap { a: u32, b: u32 },
    /// A volume extends past the end of the media.
    PastEndOfMedia { number: u32 },
    /// The EBR chain loops back on itself or runs past the entry limit; walking stopped there.
    EbrChainBroken { at_lba: u64 },
    /// An EBR sector without the 0x55AA signature; walking stopped there.
    EbrBadSignature { at_lba: u64 },
}

impl fmt::Display for TableAnomaly {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TableAnomaly::PrimaryGptInvalid => write!(f, "primary_gpt_invalid"),
            TableAnomaly::BackupGptInvalid => write!(f, "backup_gpt_invalid"),
            TableAnomaly::GptEntriesCrcMismatch => write!(f, "gpt_entries_crc_mismatch"),
            TableAnomaly::InvertedEntry { table_index } => {
                write!(f, "inverted_entry:{table_index}")
            }
            TableAnomaly::Overlap { a, b } => write!(f, "overlap:p{a}:p{b}"),
            TableAnomaly::PastEndOfMedia { number } => write!(f, "past_end_of_media:p{number}"),
            TableAnomaly::EbrChainBroken { at_lba } => write!(f, "ebr_chain_broken:{at_lba}"),
            TableAnomaly::EbrBadSignature { at_lba } => write!(f, "ebr_bad_signature:{at_lba}"),
        }
    }
}

/// A parsed volume system.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeTable {
    pub scheme: Scheme,
    pub sector_size: u32,
    /// Sorted by `number`.
    pub partitions: Vec<Partition>,
    /// Byte ranges holding the tables themselves (MBR/EBR sectors, GPT headers and entry
    /// arrays): neither a volume nor unallocated.
    pub metadata: Vec<(u64, u64)>,
    pub disk_guid: Option<Guid>,
    pub anomalies: Vec<TableAnomaly>,
}

impl VolumeTable {
    /// Records overlaps and overruns. Called once by each scheme's parser, after it has found
    /// every volume.
    pub(crate) fn finish(mut self, media_size: u64) -> Self {
        self.partitions.sort_by_key(|p| p.number);
        let mut by_start: Vec<&Partition> = self.partitions.iter().filter(|p| p.len > 0).collect();
        by_start.sort_by_key(|p| (p.offset, p.number));
        for (i, a) in by_start.iter().enumerate() {
            for b in &by_start[i + 1..] {
                if b.offset >= a.end() {
                    break;
                }
                self.anomalies.push(TableAnomaly::Overlap {
                    a: a.number,
                    b: b.number,
                });
            }
        }
        for p in &self.partitions {
            if p.end() > media_size {
                self.anomalies
                    .push(TableAnomaly::PastEndOfMedia { number: p.number });
            }
        }
        self
    }

    /// Byte ranges of the media that belong to no volume and hold no table, in order: space
    /// before the first partition, between partitions, and after the last.
    pub fn unallocated(&self, media_size: u64) -> Vec<Region> {
        let mut used: Vec<(u64, u64)> = self
            .partitions
            .iter()
            .map(|p| (p.offset, p.end()))
            .chain(
                self.metadata
                    .iter()
                    .map(|(start, len)| (*start, start.saturating_add(*len))),
            )
            .filter(|(start, end)| end > start)
            .collect();
        used.sort();
        let mut gaps = Vec::new();
        let mut cursor = 0u64;
        for (start, end) in used {
            if start > cursor {
                gaps.push((cursor, start.min(media_size)));
            }
            cursor = cursor.max(end);
            if cursor >= media_size {
                break;
            }
        }
        if cursor < media_size {
            gaps.push((cursor, media_size));
        }
        gaps.into_iter()
            .filter(|(start, end)| end > start)
            .map(|(offset, end)| Region {
                offset,
                length: end - offset,
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn part(number: u32, offset: u64, len: u64) -> Partition {
        Partition {
            number,
            table_index: number - 1,
            offset,
            len,
            kind: PartitionKind::Mbr {
                type_id: 0x07,
                bootable: false,
                logical: false,
            },
        }
    }

    fn table(partitions: Vec<Partition>, metadata: Vec<(u64, u64)>) -> VolumeTable {
        VolumeTable {
            scheme: Scheme::Mbr,
            sector_size: 512,
            partitions,
            metadata,
            disk_guid: None,
            anomalies: Vec::new(),
        }
    }

    #[test]
    fn guid_renders_in_mixed_endian_form() {
        // EFI System Partition, as stored on disk.
        let raw = [
            0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E,
            0xC9, 0x3B,
        ];
        assert_eq!(
            Guid(raw).to_string(),
            "C12A7328-F81F-11D2-BA4B-00A0C93EC93B"
        );
    }

    #[test]
    fn unallocated_is_the_complement_of_volumes_and_tables() {
        let t = table(
            vec![part(1, 1024, 1024), part(2, 4096, 1024)],
            vec![(0, 512)],
        );
        let gaps: Vec<(u64, u64)> = t
            .unallocated(8192)
            .iter()
            .map(|r| (r.offset, r.length))
            .collect();
        assert_eq!(gaps, vec![(512, 512), (2048, 2048), (5120, 3072)]);
    }

    #[test]
    fn overlaps_and_overruns_are_recorded_not_refused() {
        let t = table(vec![part(1, 0, 2048), part(2, 1024, 8192)], vec![]).finish(4096);
        assert!(t.anomalies.contains(&TableAnomaly::Overlap { a: 1, b: 2 }));
        assert!(t
            .anomalies
            .contains(&TableAnomaly::PastEndOfMedia { number: 2 }));
        assert_eq!(t.partitions.len(), 2);
    }
}
