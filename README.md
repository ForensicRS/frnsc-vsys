# frnsc-vsys

Pure rust volume system (MBR/EBR, GPT) FormatFactory for forensic-rs

Part of the [ForensicRS](https://github.com/ForensicRS) ecosystem, built on
[`forensic-rs`](https://github.com/ForensicRS/forensic-rs).

## Development

This crate is meant to be developed inside the ForensicRS workspace
(`forensic-bootstrap`), which builds it against your local `forensic-rs` checkout:

```sh
cargo test -p frnsc-vsys
../forensic-testenv/tools/fetch.py --crate frnsc-vsys   # real-world samples for the integration tests
```

## Usage

Register `VolumeSystemFactory` with a `MountResolver`, next to an image-format factory and the
filesystem factories you have. `ContainerFs` then walks from the image down to files:

```rust
use std::sync::Arc;
use forensic_rs::prelude::*;
use frnsc_vsys::VolumeSystemFactory;

let resolver = MountResolver::builder()
    .factory(Arc::new(SplitRawFactory::new()))   // disk.001, disk.002, ... -> media
    .factory(Arc::new(VolumeSystemFactory::new())) // media -> p1, p2, ...
    .build();
let fs = ContainerFs::new(Arc::new(StdVirtualFS::new()), Arc::new(resolver));
let bytes = fs.read_all(FPath::new("/cases/disk.001/media/p2"))?;
```

Each partition is a file `pN` flagged `FileAttributes::VOLUME`: a window onto the disk, never a
copy, readable by any number of threads at once.

| Where | What you get |
|---|---|
| `PathAttributes` on the root | `vsys.scheme`, `vsys.sector_size`, `vsys.partition_count`, `vsys.gpt.disk_guid`, `vsys.anomalies` |
| `PathAttributes` on `pN` | `vsys.offset`, `vsys.size`, `vsys.type_name`, `vsys.truncated`, `vsys.mbr.*` / `vsys.gpt.*` (type, GUIDs, name, flags) |
| `Unallocated` | every byte range outside all partitions and all table structures |
| `MediaMap` | a byte in `pN` mapped back to its offset on the disk |
| `VolumeSystemFs::volume_locator` | the partition as a `LocatorSegment::Volume` hop, for provenance |

## Coverage and limitations

* **MBR**: four primary entries, logical partitions through the EBR chain (types `0x05`,
  `0x0F`, `0x85`), 512-byte sectors. Primaries keep their slot number (`p1`-`p4`), logicals are
  `p5` onward in chain order.
* **GPT**: header and entry-array CRC-32 verified, backup header used when the primary is
  damaged, 512- and 4096-byte sectors. `pN` is entry index + 1.
* **Damage is reported, not refused**: CRC mismatches, a missing primary or backup header,
  EBR loops, overlapping partitions and partitions past the end of the image all appear in
  `vsys.anomalies`. Every partition that can still be located is still mounted.
* Volume boot records (FAT, NTFS, exFAT) are not mistaken for an MBR, although they end in the
  same `0x55AA`.
* Not supported yet: Apple Partition Map, BSD disklabels, LVM, Windows dynamic disks (LDM),
  and "hybrid" MBRs (the GPT is used; the MBR's extra entries are ignored). MBR on 4Kn disks
  is read with 512-byte sectors.
* No real-world samples in `forensic-testenv` yet: the tests build synthetic MBR and GPT disks
  (`src/fixtures.rs`).
