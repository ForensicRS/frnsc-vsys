//! [`VolumeSystemFs`]: a mounted volume system, one file per partition.

use std::collections::BTreeMap;
use std::sync::Arc;

use forensic_rs::prelude::*;
use forensic_rs::traits::vfs::VMetadata;

use crate::table::{Partition, PartitionKind, VolumeTable};

/// A disk's partitions as files `p1`, `p2`, ... in one root directory.
///
/// Each file is a window over the parent media flagged [`FileAttributes::VOLUME`], so a
/// filesystem factory probes it next and `ContainerFs` descends into it. Space outside every
/// partition is reachable through [`Unallocated`]; table facts and damage through
/// [`PathAttributes`] (`vsys.*`); a byte's position on the disk through [`MediaMap`].
pub struct VolumeSystemFs {
    media: Arc<dyn ReadAt>,
    table: VolumeTable,
    parent: EvidenceLocator,
    source: SourceKind,
}

enum Entry<'a> {
    Root,
    Volume(&'a Partition),
}

fn not_found(path: &FPath) -> ForensicError {
    ForensicError::path_not_found(path.as_str())
}

impl VolumeSystemFs {
    pub fn new(
        media: Arc<dyn ReadAt>,
        table: VolumeTable,
        parent: EvidenceLocator,
        source: SourceKind,
    ) -> Self {
        Self {
            media,
            table,
            parent,
            source,
        }
    }

    pub fn table(&self) -> &VolumeTable {
        &self.table
    }

    /// The full locator of partition `number`: the media it was mounted from plus a
    /// [`LocatorSegment::Volume`] hop, for provenance that names the partition rather than a
    /// path.
    pub fn volume_locator(&self, number: u32) -> Option<EvidenceLocator> {
        let partition = self.table.partitions.iter().find(|p| p.number == number)?;
        Some(self.parent.clone().push(partition.segment()))
    }

    fn entry(&self, path: &FPath) -> Option<Entry<'_>> {
        let name = path.as_str().trim_matches(['/', '\\']);
        if name.is_empty() {
            return Some(Entry::Root);
        }
        self.table
            .partitions
            .iter()
            .find(|p| p.path_name().eq_ignore_ascii_case(name))
            .map(Entry::Volume)
    }

    fn volume_metadata(partition: &Partition) -> VMetadata {
        VMetadata {
            file_type: VFileType::File,
            size: partition.len,
            allocated_size: None,
            times: MacbTimes::default(),
            id: Some(FileId::from_raw(u128::from(partition.table_index))),
            attributes: FileAttributes::VOLUME,
        }
    }

    fn window(&self, offset: u64, len: u64) -> Arc<dyn ReadAt> {
        Arc::new(WindowReadAt::new(Arc::clone(&self.media), offset, len))
    }
}

impl FileSystem for VolumeSystemFs {
    fn open(&self, path: &FPath) -> ForensicResult<Box<dyn VirtualFile>> {
        match self.entry(path) {
            Some(Entry::Volume(p)) => Ok(Box::new(ReadAtFile::new(self.window(p.offset, p.len)))),
            _ => Err(not_found(path)),
        }
    }

    fn metadata(&self, path: &FPath) -> ForensicResult<VMetadata> {
        match self.entry(path) {
            Some(Entry::Volume(p)) => Ok(Self::volume_metadata(p)),
            Some(Entry::Root) => Ok(VMetadata {
                file_type: VFileType::Directory,
                size: 0,
                allocated_size: None,
                times: MacbTimes::default(),
                id: None,
                attributes: FileAttributes::empty(),
            }),
            None => Err(not_found(path)),
        }
    }

    fn read_dir(
        &self,
        path: &FPath,
    ) -> ForensicResult<Box<dyn Iterator<Item = ForensicResult<DirEntry>> + '_>> {
        if !matches!(self.entry(path), Some(Entry::Root)) {
            return Err(not_found(path));
        }
        Ok(Box::new(self.table.partitions.iter().map(|p| {
            Ok(DirEntry {
                path: FPathBuf::from(p.path_name()),
                file_type: VFileType::File,
                metadata: Some(Self::volume_metadata(p)),
            })
        })))
    }

    fn source(&self) -> SourceKind {
        self.source
    }

    fn case_sensitivity(&self) -> CaseSensitivity {
        CaseSensitivity::Insensitive
    }

    fn as_unallocated(&self) -> Option<&dyn Unallocated> {
        Some(self)
    }

    fn as_attributes(&self) -> Option<&dyn PathAttributes> {
        Some(self)
    }

    fn as_media_map(&self) -> Option<&dyn MediaMap> {
        Some(self)
    }
}

impl Unallocated for VolumeSystemFs {
    /// Media offsets outside every partition and every table structure.
    fn unallocated_regions(&self) -> ForensicResult<Vec<Region>> {
        Ok(self.table.unallocated(self.media.size()))
    }

    /// Any in-bounds range of the media, addressed like `unallocated_regions` reports it.
    fn open_unallocated(&self, region: &Region) -> ForensicResult<Box<dyn VirtualFile>> {
        let end = region.offset.checked_add(region.length);
        if end.is_none_or(|end| end > self.media.size()) {
            return Err(ForensicError::other(
                "frnsc-vsys",
                format!(
                    "region {}+{} is outside the media",
                    region.offset, region.length
                ),
            ));
        }
        Ok(Box::new(ReadAtFile::new(
            self.window(region.offset, region.length),
        )))
    }
}

fn text(s: impl Into<String>) -> Field {
    Field::Text(Text::Owned(s.into()))
}

impl PathAttributes for VolumeSystemFs {
    /// Root: `vsys.scheme`, `vsys.sector_size`, `vsys.partition_count`, `vsys.gpt.disk_guid`,
    /// and `vsys.anomalies` when the tables are damaged. A partition: `vsys.number`,
    /// `vsys.table_index`, `vsys.offset`, `vsys.size`, `vsys.type_name` when known,
    /// `vsys.truncated` when it runs past the media, and the scheme's own entry fields under
    /// `vsys.mbr.*` or `vsys.gpt.*`.
    fn attributes(&self, path: &FPath) -> ForensicResult<BTreeMap<Text, Field>> {
        let mut attrs = BTreeMap::new();
        let mut put = |k: &'static str, v: Field| {
            attrs.insert(Text::Borrowed(k), v);
        };
        match self.entry(path).ok_or_else(|| not_found(path))? {
            Entry::Root => {
                put("vsys.scheme", text(self.table.scheme.as_str()));
                put(
                    "vsys.sector_size",
                    Field::U64(u64::from(self.table.sector_size)),
                );
                put(
                    "vsys.partition_count",
                    Field::U64(self.table.partitions.len() as u64),
                );
                if let Some(guid) = self.table.disk_guid {
                    put("vsys.gpt.disk_guid", text(guid.to_string()));
                }
                if !self.table.anomalies.is_empty() {
                    put(
                        "vsys.anomalies",
                        Field::Array(
                            self.table
                                .anomalies
                                .iter()
                                .map(|a| Text::Owned(a.to_string()))
                                .collect(),
                        ),
                    );
                }
            }
            Entry::Volume(p) => {
                put("vsys.number", Field::U64(u64::from(p.number)));
                put("vsys.table_index", Field::U64(u64::from(p.table_index)));
                put("vsys.offset", Field::U64(p.offset));
                put("vsys.size", Field::U64(p.len));
                if let Some(name) = p.type_name() {
                    put("vsys.type_name", text(name));
                }
                if p.end() > self.media.size() {
                    put("vsys.truncated", Field::U64(1));
                }
                match &p.kind {
                    PartitionKind::Mbr {
                        type_id,
                        bootable,
                        logical,
                    } => {
                        put("vsys.mbr.type", Field::U64(u64::from(*type_id)));
                        put("vsys.mbr.bootable", Field::U64(u64::from(*bootable)));
                        put("vsys.mbr.logical", Field::U64(u64::from(*logical)));
                    }
                    PartitionKind::Gpt {
                        type_guid,
                        unique_guid,
                        attributes,
                        name,
                    } => {
                        put("vsys.gpt.type_guid", text(type_guid.to_string()));
                        put("vsys.gpt.unique_guid", text(unique_guid.to_string()));
                        put("vsys.gpt.attributes", Field::U64(*attributes));
                        if !name.is_empty() {
                            put("vsys.gpt.name", text(name.clone()));
                        }
                    }
                }
            }
        }
        Ok(attrs)
    }
}

impl MediaMap for VolumeSystemFs {
    fn to_parent(&self, path: &FPath, offset: u64) -> ForensicResult<Option<MediaOffset>> {
        let Some(Entry::Volume(p)) = self.entry(path) else {
            return Err(not_found(path));
        };
        let on_media = p.offset.checked_add(offset);
        Ok(on_media
            .filter(|&at| offset < p.len && at < self.media.size())
            .map(|at| MediaOffset {
                locator: self.parent.clone(),
                offset: at,
            }))
    }
}
