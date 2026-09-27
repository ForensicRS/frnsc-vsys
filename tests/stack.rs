//! The whole storage stack through the public API: a split raw image of a GPT disk, on a real
//! filesystem, walked transparently by `ContainerFs` from the segment file down to bytes inside
//! a partition.

use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use forensic_rs::prelude::*;
use frnsc_vsys::fixtures::{gpt_disk, GptPart, BASIC_DATA, LINUX_FS};
use frnsc_vsys::VolumeSystemFactory;

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("frnsc-vsys-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn write(&self, name: &str, bytes: &[u8]) -> String {
        let path = self.0.join(name);
        std::fs::File::create(&path)
            .unwrap()
            .write_all(bytes)
            .unwrap();
        path.to_str().unwrap().replace('\\', "/")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn disk() -> Vec<u8> {
    let mut disk = gpt_disk(
        512,
        4096,
        &[
            GptPart {
                type_guid: BASIC_DATA,
                first_lba: 64,
                last_lba: 1023,
                name: "Data",
            },
            GptPart {
                type_guid: LINUX_FS,
                first_lba: 2048,
                last_lba: 3999,
                name: "root",
            },
        ],
    );
    // A marker straddling where the image will be split, inside p2.
    let at = 2048 * 512 + 300_000;
    disk[at..at + 11].copy_from_slice(b"hello, disk");
    disk
}

#[test]
fn a_partition_inside_a_split_image_is_an_ordinary_path() {
    let scratch = Scratch::new("stack");
    let disk = disk();
    let split = 2048 * 512 + 300_005; // mid-marker, so the read must cross segments
    let first = scratch.write("disk.001", &disk[..split]);
    scratch.write("disk.002", &disk[split..]);

    let resolver = MountResolver::builder()
        .factory(Arc::new(SplitRawFactory::new()))
        .factory(Arc::new(VolumeSystemFactory::new()))
        .build();
    let fs = ContainerFs::new(Arc::new(StdVirtualFS::new()), Arc::new(resolver));

    // Both factories claim disk.001 Exact (it starts with a verified GPT); split-raw must win,
    // or p2 would be cut at the segment boundary. The resolver breaks the tie by name.
    let root: Vec<String> = fs
        .read_dir(FPath::new(&format!("{first}/media")))
        .unwrap()
        .map(|e| {
            e.unwrap()
                .path
                .as_str()
                .rsplit('/')
                .next()
                .unwrap()
                .to_string()
        })
        .collect();
    assert_eq!(root, ["p1", "p2"]);

    let p2 = format!("{first}/media/p2");
    assert_eq!(fs.metadata(FPath::new(&p2)).unwrap().size, 1952 * 512);
    let bytes = fs.read_all(FPath::new(&p2)).unwrap();
    assert_eq!(&bytes[300_000..300_011], b"hello, disk");
}
