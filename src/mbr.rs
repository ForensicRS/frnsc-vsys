//! Master Boot Record partition tables, including logical partitions reached through the
//! Extended Boot Record chain.
//!
//! LBAs are taken as 512-byte sectors: an MBR records no sector size of its own, and a
//! 4Kn disk that needs a larger one is, in practice, partitioned with GPT.

use std::collections::BTreeSet;

use forensic_rs::prelude::*;

use crate::table::{Partition, PartitionKind, Scheme, TableAnomaly, VolumeTable};

pub const SECTOR: u64 = 512;
const TABLE_OFFSET: usize = 446;
pub const PROTECTIVE: u8 = 0xEE;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MbrEntry {
    pub status: u8,
    pub type_id: u8,
    pub lba_start: u32,
    pub sectors: u32,
}

impl MbrEntry {
    pub fn is_empty(&self) -> bool {
        self.type_id == 0 || self.sectors == 0
    }

    pub fn is_extended(&self) -> bool {
        matches!(self.type_id, 0x05 | 0x0F | 0x85)
    }
}

pub fn has_signature(sector: &[u8]) -> bool {
    sector.len() >= 512 && sector[510] == 0x55 && sector[511] == 0xAA
}

pub fn entries(sector: &[u8]) -> ForensicResult<[MbrEntry; 4]> {
    let mut reader = ByteReader::new(sector);
    reader.seek_to(TABLE_OFFSET)?;
    let mut out = [MbrEntry {
        status: 0,
        type_id: 0,
        lba_start: 0,
        sectors: 0,
    }; 4];
    for entry in &mut out {
        let status = reader.read_u8()?;
        reader.skip(3)?; // CHS first
        let type_id = reader.read_u8()?;
        reader.skip(3)?; // CHS last
        let lba_start = reader.read_u32_le()?;
        let sectors = reader.read_u32_le()?;
        *entry = MbrEntry {
            status,
            type_id,
            lba_start,
            sectors,
        };
    }
    Ok(out)
}

/// A FAT/NTFS/exFAT volume boot record also ends in `0x55AA`, and its boot code sits where an
/// MBR keeps its table. Recognising one is what stops this crate from claiming a partition (or
/// an unpartitioned "superfloppy") as a disk and reading boot code as partition entries.
pub fn looks_like_boot_sector(sector: &[u8]) -> bool {
    if sector.len() < 512 {
        return false;
    }
    let oem = &sector[3..11];
    if oem == b"NTFS    " || oem == b"EXFAT   " {
        return true;
    }
    let bytes_per_sector = u16::from_le_bytes([sector[11], sector[12]]);
    let sectors_per_cluster = sector[13];
    let reserved = u16::from_le_bytes([sector[14], sector[15]]);
    let fats = sector[16];
    let fat_label = &sector[54..57] == b"FAT" || &sector[82..87] == b"FAT32";
    matches!(bytes_per_sector, 512 | 1024 | 2048 | 4096)
        && sectors_per_cluster.is_power_of_two()
        && reserved > 0
        && (1..=2).contains(&fats)
        && fat_label
}

/// Sector 0 holds a plausible partition table: the signature, only valid status bytes, at
/// least one entry in use, and not a volume boot record.
pub fn looks_like_mbr(sector: &[u8]) -> bool {
    if !has_signature(sector) || looks_like_boot_sector(sector) {
        return false;
    }
    let Ok(entries) = entries(sector) else {
        return false;
    };
    entries.iter().all(|e| matches!(e.status, 0x00 | 0x80))
        && entries.iter().any(|e| !e.is_empty())
        && entries
            .iter()
            .filter(|e| !e.is_empty())
            .all(|e| e.lba_start > 0)
}

pub fn is_protective(sector: &[u8]) -> bool {
    entries(sector).is_ok_and(|entries| entries.iter().any(|e| e.type_id == PROTECTIVE))
}

pub fn parse(media: &dyn ReadAt, max_entries: u64) -> ForensicResult<VolumeTable> {
    let mut sector = [0u8; 512];
    media.read_exact_at(0, &mut sector)?;
    if !looks_like_mbr(&sector) {
        return Err(ForensicError::other(
            "frnsc-vsys",
            "no MBR partition table in sector 0".to_string(),
        ));
    }
    let primary = entries(&sector)?;
    let mut table = VolumeTable {
        scheme: Scheme::Mbr,
        sector_size: SECTOR as u32,
        partitions: Vec::new(),
        metadata: vec![(0, SECTOR)],
        disk_guid: None,
        anomalies: Vec::new(),
    };

    let mut next_logical = 5u32;
    let mut chain_index = 4u32;
    for (slot, entry) in primary.iter().enumerate() {
        if entry.is_empty() {
            continue;
        }
        if entry.is_extended() {
            walk_ebr_chain(
                media,
                u64::from(entry.lba_start),
                max_entries,
                &mut next_logical,
                &mut chain_index,
                &mut table,
            );
            continue;
        }
        table.partitions.push(Partition {
            number: slot as u32 + 1,
            table_index: slot as u32,
            offset: u64::from(entry.lba_start) * SECTOR,
            len: u64::from(entry.sectors) * SECTOR,
            kind: PartitionKind::Mbr {
                type_id: entry.type_id,
                bootable: entry.status == 0x80,
                logical: false,
            },
        });
    }
    Ok(table.finish(media.size()))
}

/// Follows one extended partition's EBR chain. Each EBR's first entry is a logical partition
/// relative to that EBR; its second points at the next EBR, relative to the extended
/// partition's start. A loop, an over-long chain or a bad sector ends the walk with an
/// anomaly, keeping every logical partition found up to there.
fn walk_ebr_chain(
    media: &dyn ReadAt,
    extended_start: u64,
    max_entries: u64,
    next_logical: &mut u32,
    chain_index: &mut u32,
    table: &mut VolumeTable,
) {
    let mut visited = BTreeSet::new();
    let mut relative = 0u64;
    loop {
        let ebr_lba = extended_start + relative;
        if !visited.insert(ebr_lba) || visited.len() as u64 > max_entries {
            table
                .anomalies
                .push(TableAnomaly::EbrChainBroken { at_lba: ebr_lba });
            return;
        }
        let mut sector = [0u8; 512];
        let readable = ebr_lba
            .checked_mul(SECTOR)
            .is_some_and(|at| media.read_exact_at(at, &mut sector).is_ok());
        let Some(ebr) = readable
            .then(|| entries(&sector).ok())
            .flatten()
            .filter(|_| has_signature(&sector))
        else {
            table
                .anomalies
                .push(TableAnomaly::EbrBadSignature { at_lba: ebr_lba });
            return;
        };
        table.metadata.push((ebr_lba * SECTOR, SECTOR));

        let logical = ebr[0];
        if !logical.is_empty() {
            table.partitions.push(Partition {
                number: *next_logical,
                table_index: *chain_index,
                offset: (ebr_lba + u64::from(logical.lba_start)) * SECTOR,
                len: u64::from(logical.sectors) * SECTOR,
                kind: PartitionKind::Mbr {
                    type_id: logical.type_id,
                    bootable: logical.status == 0x80,
                    logical: true,
                },
            });
            *next_logical += 1;
        }
        *chain_index += 1;

        let link = ebr[1];
        if !link.is_extended() || link.lba_start == 0 {
            return;
        }
        relative = u64::from(link.lba_start);
    }
}
