//! GUID Partition Tables: header and entry-array CRCs checked, the backup header used when the
//! primary is damaged, 512- and 4096-byte sectors detected from where the header is.

use forensic_rs::prelude::*;

use crate::crc32::crc32;
use crate::table::{Guid, Partition, PartitionKind, Scheme, TableAnomaly, VolumeTable};

pub const SIGNATURE: &[u8; 8] = b"EFI PART";
/// Sector sizes tried, in order, when looking for the primary header at LBA 1.
pub const SECTOR_SIZES: [u32; 2] = [512, 4096];
/// An entry array larger than this is not a real disk's (the norm is 16 KiB).
const MAX_ENTRY_ARRAY: u64 = 16 << 20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub my_lba: u64,
    pub alternate_lba: u64,
    pub first_usable: u64,
    pub last_usable: u64,
    pub disk_guid: Guid,
    pub entries_lba: u64,
    pub num_entries: u32,
    pub entry_size: u32,
    pub entries_crc: u32,
}

/// Parses and verifies one header sector. `Err` carries why it is unusable.
pub fn parse_header(sector: &[u8], max_entries: u64) -> ForensicResult<Header> {
    let mut r = ByteReader::new(sector);
    let signature: [u8; 8] = r.read_fixed()?;
    if &signature != SIGNATURE {
        return Err(ForensicError::other(
            "frnsc-vsys",
            "no GPT signature".to_string(),
        ));
    }
    let _revision = r.read_u32_le()?;
    let header_size = r.read_u32_le()? as usize;
    let stored_crc = r.read_u32_le()?;
    if !(92..=sector.len()).contains(&header_size) {
        return Err(ForensicError::other(
            "frnsc-vsys",
            format!("GPT header size {header_size} out of range"),
        ));
    }
    let mut copy = sector[..header_size].to_vec();
    copy[16..20].fill(0);
    if crc32(&copy) != stored_crc {
        return Err(ForensicError::other(
            "frnsc-vsys",
            "GPT header CRC mismatch".to_string(),
        ));
    }
    r.skip(4)?;
    let header = Header {
        my_lba: r.read_u64_le()?,
        alternate_lba: r.read_u64_le()?,
        first_usable: r.read_u64_le()?,
        last_usable: r.read_u64_le()?,
        disk_guid: Guid(r.read_fixed()?),
        entries_lba: r.read_u64_le()?,
        num_entries: r.read_u32_le()?,
        entry_size: r.read_u32_le()?,
        entries_crc: r.read_u32_le()?,
    };
    if header.entry_size < 128 || !header.entry_size.is_multiple_of(8) {
        return Err(ForensicError::other(
            "frnsc-vsys",
            format!("GPT entry size {} invalid", header.entry_size),
        ));
    }
    let array = u64::from(header.num_entries) * u64::from(header.entry_size);
    if u64::from(header.num_entries) > max_entries || array > MAX_ENTRY_ARRAY {
        return Err(ForensicError::other(
            "frnsc-vsys",
            format!(
                "GPT declares {} entries of {} bytes",
                header.num_entries, header.entry_size
            ),
        ));
    }
    Ok(header)
}

/// The sector size whose LBA 1 carries the GPT signature, if either does.
pub fn find_sector_size(media: &dyn ReadAt) -> Option<u32> {
    SECTOR_SIZES.into_iter().find(|&ss| {
        let mut sig = [0u8; 8];
        media.read_exact_at(u64::from(ss), &mut sig).is_ok() && &sig == SIGNATURE
    })
}

fn read_header(
    media: &dyn ReadAt,
    lba: u64,
    sector_size: u32,
    max_entries: u64,
) -> ForensicResult<Header> {
    let at = lba.checked_mul(u64::from(sector_size)).ok_or_else(|| {
        ForensicError::other("frnsc-vsys", format!("GPT header LBA {lba} overflows"))
    })?;
    let mut sector = vec![0u8; sector_size as usize];
    media.read_exact_at(at, &mut sector)?;
    parse_header(&sector, max_entries)
}

pub fn parse(
    media: &dyn ReadAt,
    sector_size: u32,
    max_entries: u64,
) -> ForensicResult<VolumeTable> {
    let ss = u64::from(sector_size);
    let media_size = media.size();
    let last_lba = (media_size / ss).saturating_sub(1);
    let mut anomalies = Vec::new();

    let header = match read_header(media, 1, sector_size, max_entries) {
        Ok(primary) => {
            // A primary pointing past the media is the usual truncated image: say so, but the
            // primary is complete on its own.
            if read_header(media, primary.alternate_lba, sector_size, max_entries).is_err() {
                anomalies.push(TableAnomaly::BackupGptInvalid);
            }
            primary
        }
        Err(primary_err) => {
            anomalies.push(TableAnomaly::PrimaryGptInvalid);
            read_header(media, last_lba, sector_size, max_entries).map_err(|_| {
                ForensicError::other(
                    "frnsc-vsys",
                    format!("no usable GPT header (primary: {primary_err}; backup also unusable)"),
                )
            })?
        }
    };

    let array_len = u64::from(header.num_entries) * u64::from(header.entry_size);
    let mut array = vec![0u8; array_len as usize];
    let array_at = header.entries_lba.checked_mul(ss).ok_or_else(|| {
        ForensicError::other("frnsc-vsys", "GPT entry array LBA overflows".to_string())
    })?;
    media.read_exact_at(array_at, &mut array)?;
    if crc32(&array) != header.entries_crc {
        anomalies.push(TableAnomaly::GptEntriesCrcMismatch);
    }

    let mut partitions = Vec::new();
    for (index, raw) in array.chunks_exact(header.entry_size as usize).enumerate() {
        let index = index as u32;
        let mut r = ByteReader::new(raw);
        let type_guid = Guid(r.read_fixed()?);
        if type_guid.is_zero() {
            continue;
        }
        let unique_guid = Guid(r.read_fixed()?);
        let first = r.read_u64_le()?;
        let last = r.read_u64_le()?;
        let attributes = r.read_u64_le()?;
        let name_bytes = r.read_bytes(72)?;
        if last < first {
            anomalies.push(TableAnomaly::InvertedEntry { table_index: index });
            continue;
        }
        let units: Vec<u16> = name_bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .take_while(|&u| u != 0)
            .collect();
        partitions.push(Partition {
            number: index + 1,
            table_index: index,
            offset: first.saturating_mul(ss),
            len: (last - first + 1).saturating_mul(ss),
            kind: PartitionKind::Gpt {
                type_guid,
                unique_guid,
                attributes,
                name: String::from_utf16_lossy(&units),
            },
        });
    }

    // Everything outside the usable range is table: protective MBR, both headers, both arrays.
    let usable_start = header.first_usable.saturating_mul(ss);
    let usable_end = header.last_usable.saturating_add(1).saturating_mul(ss);
    let metadata = vec![
        (0, usable_start),
        (usable_end, media_size.saturating_sub(usable_end)),
    ];

    Ok(VolumeTable {
        scheme: Scheme::Gpt,
        sector_size,
        partitions,
        metadata,
        disk_guid: Some(header.disk_guid),
        anomalies,
    }
    .finish(media_size))
}
