//! Filesystem and property tests for the directory tree (#105).
#![cfg(feature = "dir-tree")]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use content_addressable::store::MemoryStore;
use content_addressable::store::NodeStoreExt;
use content_addressable::structures::dir_tree::{resolve, snapshot, DirNode, DirTreeError, Link};
#[cfg(feature = "multi-digest")]
use content_addressable::structures::dir_tree::{snapshot_with, DigestAlg};
use content_addressable::ContentAddressable;
#[cfg(feature = "multi-digest")]
use content_addressable::ForeignCid;
use proptest::prelude::*;

/// A unique scratch dir, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        let p = std::env::temp_dir().join(format!(
            "ca-dir-tree-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write(root: &Path, rel: &str, bytes: &[u8]) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, bytes).unwrap();
}

#[test]
fn snapshot_is_stable_and_sensitive() {
    let (a, b) = (Scratch::new(), Scratch::new());
    // same content, written in opposite orders
    write(&a.0, "x/one.txt", b"1");
    write(&a.0, "two.txt", b"2");
    write(&b.0, "two.txt", b"2");
    write(&b.0, "x/one.txt", b"1");
    let mut s = MemoryStore::new();
    let ra = snapshot(&mut s, &a.0).unwrap();
    assert_eq!(ra, snapshot(&mut s, &b.0).unwrap());
    write(&b.0, "x/one.txt", b"1!");
    assert_ne!(ra, snapshot(&mut s, &b.0).unwrap());
}

#[test]
fn a_single_file_snapshots_to_a_file_link_that_resolves_and_verifies() {
    // #109: a regular file is a root; the cited id is the Link's id.
    let d = Scratch::new();
    write(&d.0, "f.txt", b"hello");
    let mut s = MemoryStore::new();
    let link = snapshot(&mut s, &d.0.join("f.txt")).unwrap();
    assert!(matches!(&link, Link::File { size: 5, .. }), "{link:?}");
    let root = link.content_id().unwrap();
    let p = resolve(&s, &root, "").unwrap();
    p.verify_file(&root, b"hello").unwrap();
    assert!(p.verify_file(&root, b"hellO").is_err());
    assert!(matches!(
        resolve(&s, &root, "x"),
        Err(DirTreeError::NotADirectory { .. })
    ));

    // the same bytes as a one-file directory get a different root
    let dir = snapshot(&mut s, &d.0).unwrap();
    assert!(matches!(dir, Link::Dir { .. }));
    assert_ne!(dir.content_id().unwrap(), root);
}

#[cfg(feature = "multi-digest")]
#[test]
fn a_single_file_root_carries_and_verifies_extra_digests() {
    let d = Scratch::new();
    write(&d.0, "f", b"abc");
    let mut s = MemoryStore::new();
    let link = snapshot_with(&mut s, &d.0.join("f"), &[DigestAlg::Sha256, DigestAlg::Md5]).unwrap();
    let Link::File { also, .. } = &link else {
        panic!("not a file")
    };
    assert_eq!(also.len(), 2);
    let root = link.content_id().unwrap();
    let p = resolve(&s, &root, "").unwrap();
    p.verify_file(&root, b"abc").unwrap();
    assert!(p.verify_file(&root, b"abd").is_err());
    assert_ne!(
        root,
        snapshot(&mut s, &d.0.join("f"))
            .unwrap()
            .content_id()
            .unwrap()
    );
}

/// The entries of the directory a snapshot's root link names.
fn root_entries(s: &MemoryStore, root: &Link) -> BTreeMap<String, Link> {
    let Link::Dir { id } = root else {
        panic!("not a directory root: {root:?}")
    };
    s.get_node::<DirNode>(id).unwrap().entries().clone()
}

/// #110: a symlink is recorded as its target text and never read through.
#[cfg(unix)]
#[test]
fn symlinks_are_recorded_and_never_followed() {
    use std::os::unix::fs::symlink;
    let (d, outside) = (Scratch::new(), Scratch::new());
    write(&outside.0, "secret.txt", b"one");
    symlink(outside.0.join("secret.txt"), d.0.join("out")).unwrap();
    symlink(&outside.0, d.0.join("outdir")).unwrap();
    symlink("no/such/file", d.0.join("dangling")).unwrap();

    let mut s = MemoryStore::new();
    let root = snapshot(&mut s, &d.0).unwrap();
    let entries = root_entries(&s, &root);
    let target = |name: &str| match &entries[name] {
        Link::Symlink { target } => target.clone(),
        other => panic!("{name} is not a symlink: {other:?}"),
    };
    assert_eq!(target("dangling"), b"no/such/file");
    assert_eq!(
        target("out"),
        outside.0.join("secret.txt").to_str().unwrap().as_bytes()
    );
    assert_eq!(target("outdir"), outside.0.to_str().unwrap().as_bytes());

    // What a link points at is not part of the tree: changing it changes
    // nothing, and no path resolves through the link.
    write(&outside.0, "secret.txt", b"two");
    assert_eq!(root, snapshot(&mut s, &d.0).unwrap());
    let id = root.content_id().unwrap();
    for path in ["out", "outdir/secret.txt"] {
        assert!(matches!(
            resolve(&s, &id, path),
            Err(DirTreeError::Symlink { .. })
        ));
    }

    // A link is a root too.
    assert_eq!(
        snapshot(&mut s, &d.0.join("dangling")).unwrap(),
        Link::Symlink {
            target: b"no/such/file".to_vec()
        }
    );
}

/// #110: a non-UTF-8 target is kept byte for byte.
#[cfg(unix)]
#[test]
fn a_symlink_target_need_not_be_utf8() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let d = Scratch::new();
    std::os::unix::fs::symlink(OsStr::from_bytes(b"caf\xe9"), d.0.join("l")).unwrap();
    let mut s = MemoryStore::new();
    let root = snapshot(&mut s, &d.0).unwrap();
    assert_eq!(
        root_entries(&s, &root)["l"],
        Link::Symlink {
            target: b"caf\xe9".to_vec()
        }
    );
}

/// #110: the owner's execute bit is recorded, and it is part of the id.
#[cfg(unix)]
#[test]
fn the_executable_bit_is_recorded() {
    use std::os::unix::fs::PermissionsExt;
    let d = Scratch::new();
    write(&d.0, "plain", b"#!/bin/sh\n");
    write(&d.0, "run", b"#!/bin/sh\n");
    let chmod = |mode| fs::set_permissions(d.0.join("run"), fs::Permissions::from_mode(mode));
    chmod(0o755).unwrap();
    let mut s = MemoryStore::new();
    let root = snapshot(&mut s, &d.0).unwrap();
    let entries = root_entries(&s, &root);
    assert!(matches!(entries["run"], Link::File { exec: true, .. }));
    assert!(matches!(entries["plain"], Link::File { exec: false, .. }));
    // Same bytes, so only the bit tells them apart.
    assert_ne!(entries["run"], entries["plain"]);

    chmod(0o644).unwrap();
    let plain = snapshot(&mut s, &d.0).unwrap();
    assert_ne!(root, plain);
    assert_eq!(root_entries(&s, &plain)["run"], entries["plain"]);
}

#[cfg(unix)]
#[test]
fn fifos_are_refused() {
    let mut s = MemoryStore::new();
    let f = Scratch::new();
    let fifo = f.0.join("pipe");
    let ok = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .map(|st| st.success())
        .unwrap_or(false);
    if ok {
        assert!(matches!(
            snapshot(&mut s, &fifo),
            Err(DirTreeError::UnsupportedFileType { .. })
        ));
        assert!(matches!(
            snapshot(&mut s, &f.0),
            Err(DirTreeError::UnsupportedFileType { .. })
        ));
    }
}

#[cfg(unix)]
#[test]
fn non_utf8_names_are_refused() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let d = Scratch::new();
    // Some filesystems (e.g. macOS APFS) refuse to create such a name; skip there.
    if fs::write(d.0.join(OsStr::from_bytes(b"\xff")), b"x").is_err() {
        return;
    }
    let r = snapshot(&mut MemoryStore::new(), &d.0);
    assert!(matches!(r, Err(DirTreeError::InvalidName { .. })), "{r:?}");
}

#[test]
fn empty_dirs_are_allowed() {
    let d = Scratch::new();
    fs::create_dir(d.0.join("empty")).unwrap();
    snapshot(&mut MemoryStore::new(), &d.0).unwrap();
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// acceptance 5: build -> resolve -> verify round-trips for every file.
    #[test]
    fn random_trees_round_trip(
        files in proptest::collection::btree_map(
            proptest::collection::vec("[a-z]{1,3}", 1..4).prop_map(|v| v.join("/")),
            proptest::collection::vec(any::<u8>(), 0..16),
            1..12,
        )
    ) {
        // A path that is both a file and a directory prefix cannot exist on disk.
        let paths: Vec<&String> = files.keys().collect();
        prop_assume!(!paths.iter().any(|p| paths.iter().any(|q| q.starts_with(&format!("{p}/")))));

        let d = Scratch::new();
        for (p, b) in &files {
            write(&d.0, p, b);
        }
        let mut s = MemoryStore::new();
        let root = snapshot(&mut s, &d.0).unwrap().content_id().unwrap();
        let expected: BTreeMap<_, _> = files.iter().collect();
        for (p, b) in expected {
            let proof = resolve(&s, &root, p).unwrap();
            prop_assert_eq!(proof.nodes.len(), p.split('/').count() + 1);
            prop_assert!(proof.verify(&root).is_ok());
            prop_assert!(proof.verify_file(&root, b).is_ok());
            let mut bad = b.clone();
            bad.push(0);
            prop_assert!(proof.verify_file(&root, &bad).is_err());
        }
    }
}

#[cfg(feature = "multi-digest")]
#[test]
fn snapshot_with_carries_digests_that_verify_file_checks() {
    let d = Scratch::new();
    write(&d.0, "x/f.txt", b"abc");
    let mut s = MemoryStore::new();
    let plain = snapshot(&mut s, &d.0).unwrap().content_id().unwrap();
    let multi = snapshot_with(&mut s, &d.0, &[DigestAlg::Sha256, DigestAlg::Md5])
        .unwrap()
        .content_id()
        .unwrap();
    assert_ne!(plain, multi, "also is part of the hashed node");
    assert_eq!(
        plain,
        snapshot_with(&mut s, &d.0, &[])
            .unwrap()
            .content_id()
            .unwrap()
    );

    let p = resolve(&s, &multi, "x/f.txt").unwrap();
    // Exactly the two RFC digests of "abc" (6234 / 1321): dropping either fails.
    let cid = |code: u64, hex: &str| {
        let d: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let mh = ipld_core::cid::multihash::Multihash::wrap(code, &d).unwrap();
        ForeignCid::new(ipld_core::cid::Cid::new_v1(0x55, mh)).unwrap()
    };
    let want = [
        cid(
            0x12,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ),
        cid(0xd5, "900150983cd24fb0d6963f7d28e17f72"),
    ];
    let Link::File { also, .. } = &p.file else {
        panic!("not a file")
    };
    assert_eq!(also.iter().copied().collect::<Vec<_>>().len(), 2);
    assert!(want.iter().all(|w| also.contains(w)), "{also:?}");
    p.verify_file(&multi, b"abc").unwrap();
    assert!(p.verify_file(&multi, b"abd").is_err());
}

#[cfg(feature = "multi-digest")]
#[test]
fn a_file_root_checks_each_extra_digest_on_its_own() {
    // #109 review: BLAKE3 and size are RIGHT for "abc"; one extra digest is of
    // other bytes. Only the `also` check can catch it.
    let cid = |code: u64, digest: &[u8]| {
        let mh = ipld_core::cid::multihash::Multihash::wrap(code, digest).unwrap();
        ForeignCid::new(ipld_core::cid::Cid::new_v1(0x55, mh)).unwrap()
    };
    let hex = |s: &str| -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    };
    let sha_abc = cid(
        0x12,
        &hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
    );
    let md5_abc = cid(0xd5, &hex("900150983cd24fb0d6963f7d28e17f72"));
    let (sha_bad, md5_bad) = (cid(0x12, &[9u8; 32]), cid(0xd5, &[9u8; 16]));
    for also in [[sha_bad, md5_abc], [sha_abc, md5_bad]] {
        let link = Link::File {
            id: content_addressable::RawContentId::from_content(b"abc"),
            size: 3,
            also: also.into_iter().collect(),
            exec: false,
        };
        let mut s = MemoryStore::new();
        let root = s.put_node(&link).unwrap();
        let p = resolve(&s, &root, "").unwrap();
        let r = p.verify_file(&root, b"abc");
        assert!(matches!(r, Err(DirTreeError::ProofMismatch)), "{r:?}");
    }
}
