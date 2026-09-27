//! Synthetic disks for tests: valid MBR and GPT layouts, built in memory. Not part of the
//! public API.

use crate::crc32::crc32;

/// Microsoft Basic Data, as stored on disk.
pub const BASIC_DATA: [u8; 16] = [
    0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7,
];
/// Linux filesystem data, as stored on disk.
pub const LINUX_FS: [u8; 16] = [
    0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47, 0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4,
];

pub struct GptPart {
    pub type_guid: [u8; 16],
    pub first_lba: u64,
    pub last_lba: u64,
    pub name: &'static str,
}

const ENTRIES: usize = 128;
const ENTRY_SIZE: usize = 128;

fn put(disk: &mut [u8], at: usize, bytes: &[u8]) {
    disk[at..at + bytes.len()].copy_from_slice(bytes);
}

/// A GPT disk of `total_sectors`: protective MBR, primary header and array at LBA 1-2, backup
/// array and header at the end, every CRC correct.
pub fn gpt_disk(sector_size: u32, total_sectors: u64, parts: &[GptPart]) -> Vec<u8> {
    let ss = sector_size as usize;
    let mut disk = vec![0u8; ss * total_sectors as usize];

    // Protective MBR.
    disk[446 + 4] = 0xEE;
    put(&mut disk, 446 + 8, &1u32.to_le_bytes());
    put(
        &mut disk,
        446 + 12,
        &((total_sectors - 1).min(u64::from(u32::MAX)) as u32).to_le_bytes(),
    );
    disk[510] = 0x55;
    disk[511] = 0xAA;

    let mut array = vec![0u8; ENTRIES * ENTRY_SIZE];
    for (i, part) in parts.iter().enumerate() {
        let e = &mut array[i * ENTRY_SIZE..(i + 1) * ENTRY_SIZE];
        e[..16].copy_from_slice(&part.type_guid);
        e[16] = i as u8 + 1; // unique GUID
        e[32..40].copy_from_slice(&part.first_lba.to_le_bytes());
        e[40..48].copy_from_slice(&part.last_lba.to_le_bytes());
        for (j, unit) in part.name.encode_utf16().enumerate() {
            e[56 + 2 * j..58 + 2 * j].copy_from_slice(&unit.to_le_bytes());
        }
    }
    let array_crc = crc32(&array);
    let array_sectors = (array.len() as u64).div_ceil(u64::from(sector_size));
    let last = total_sectors - 1;
    let backup_array = last - array_sectors;
    let first_usable = 2 + array_sectors;
    let last_usable = backup_array - 1;

    let header = |my: u64, alt: u64, entries: u64| {
        let mut h = vec![0u8; 92];
        h[..8].copy_from_slice(b"EFI PART");
        h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        h[12..16].copy_from_slice(&92u32.to_le_bytes());
        h[24..32].copy_from_slice(&my.to_le_bytes());
        h[32..40].copy_from_slice(&alt.to_le_bytes());
        h[40..48].copy_from_slice(&first_usable.to_le_bytes());
        h[48..56].copy_from_slice(&last_usable.to_le_bytes());
        h[56..72].copy_from_slice(&[0x42; 16]);
        h[72..80].copy_from_slice(&entries.to_le_bytes());
        h[80..84].copy_from_slice(&(ENTRIES as u32).to_le_bytes());
        h[84..88].copy_from_slice(&(ENTRY_SIZE as u32).to_le_bytes());
        h[88..92].copy_from_slice(&array_crc.to_le_bytes());
        let crc = crc32(&h);
        h[16..20].copy_from_slice(&crc.to_le_bytes());
        h
    };
    put(&mut disk, ss, &header(1, last, 2));
    put(&mut disk, 2 * ss, &array);
    put(&mut disk, backup_array as usize * ss, &array);
    put(
        &mut disk,
        last as usize * ss,
        &header(last, 1, backup_array),
    );
    disk
}

pub struct MbrPart {
    pub slot: usize,
    pub type_id: u8,
    pub bootable: bool,
    pub lba_start: u32,
    pub sectors: u32,
}

/// One logical partition and the EBR that declares it, in absolute LBAs.
pub struct Logical {
    pub ebr_lba: u32,
    pub start_lba: u32,
    pub sectors: u32,
    pub type_id: u8,
}

pub struct Extended {
    pub slot: usize,
    pub start_lba: u32,
    pub sectors: u32,
    pub logicals: Vec<Logical>,
}

fn mbr_entry(
    disk: &mut [u8],
    sector_at: usize,
    slot: usize,
    status: u8,
    type_id: u8,
    lba: u32,
    sectors: u32,
) {
    let at = sector_at + 446 + 16 * slot;
    disk[at] = status;
    disk[at + 4] = type_id;
    put(disk, at + 8, &lba.to_le_bytes());
    put(disk, at + 12, &sectors.to_le_bytes());
}

/// An MBR disk of `total_sectors` 512-byte sectors, with an optional extended partition whose
/// EBR chain declares `logicals` in order.
pub fn mbr_disk(total_sectors: u32, primaries: &[MbrPart], extended: Option<Extended>) -> Vec<u8> {
    let mut disk = vec![0u8; 512 * total_sectors as usize];
    for p in primaries {
        mbr_entry(
            &mut disk,
            0,
            p.slot,
            if p.bootable { 0x80 } else { 0 },
            p.type_id,
            p.lba_start,
            p.sectors,
        );
    }
    if let Some(ext) = extended {
        mbr_entry(&mut disk, 0, ext.slot, 0, 0x0F, ext.start_lba, ext.sectors);
        for (i, l) in ext.logicals.iter().enumerate() {
            let ebr = 512 * l.ebr_lba as usize;
            mbr_entry(
                &mut disk,
                ebr,
                0,
                0,
                l.type_id,
                l.start_lba - l.ebr_lba,
                l.sectors,
            );
            if let Some(next) = ext.logicals.get(i + 1) {
                mbr_entry(
                    &mut disk,
                    ebr,
                    1,
                    0,
                    0x05,
                    next.ebr_lba - ext.start_lba,
                    next.sectors + 1,
                );
            }
            disk[ebr + 510] = 0x55;
            disk[ebr + 511] = 0xAA;
        }
    }
    disk[510] = 0x55;
    disk[511] = 0xAA;
    disk
}
