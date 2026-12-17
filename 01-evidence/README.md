# 1. Evidence and integrity

The case comes with two evidence files and their reference hashes.

| File | Size in bytes | Content |
|------|---------------|---------|
| incident-disk.raw | 26 843 545 600 | Raw disk image, one NTFS partition |
| incident-mem.raw | 1 073 676 288 | Memory dump |
| hashes.txt | 465 | Reference MD5 and SHA-256 |

Notations used in all commands:

- `$E`: folder of the extracted evidence, `~/FORENSIC/evidence`
- `$P`: password of the 7z archives
- relative paths start from the work folder `~/FORENSIC/manuel`
- `extract/inode_N`: file extracted from the image with icat, N is its MFT inode
- `-o 2048`: start of the NTFS partition, in sectors

## Extraction

Both archives are extracted with 7-Zip. The disk image is written as a sparse file, so it does not use 25 GB on the analysis machine.

```
export E=~/FORENSIC/evidence
7z x -p"$P" -o$E ~/FORENSIC/incident-mem.7z
7z x -p"$P" -so ~/FORENSIC/incident-disk.7z | dd of=$E/incident-disk.raw bs=1M conv=sparse status=progress
```

![Both evidence files extracted](captures/01_ls_evidence.png)

![Real space used, sparse file](captures/02_du_evidence.png)

## Hash check

MD5, SHA-256 and size of each file, compared to hashes.txt.

| Evidence | Algorithm | Computed hash | Result |
|----------|-----------|---------------|--------|
| mem.raw | MD5 | d7d9964aa534d4c28286d9785b57db67 | identical |
| mem.raw | SHA-256 | 40f337bda1e23bd868644963065f85da027ecafe82306fa409e8874b8c45f534 | identical |
| disk.raw | MD5 | fb4b8c1f9cf5217612b67a0168589448 | identical |
| disk.raw | SHA-256 | be538881f0a91609efc63666ef8475bdba4c3819866ea468dc09b8a65de3900a | identical |

![Memory dump: MD5](captures/03_memoire_md5.png)

![Memory dump: SHA-256](captures/04_memoire_sha256.png)

![Memory dump: size](captures/05_memoire_taille.png)

![Disk image: MD5](captures/06_disque_md5.png)

![Disk image: SHA-256](captures/07_disque_sha256.png)

![Disk image: size](captures/08_disque_taille.png)

![hashes.txt: reference values](captures/09_reference_hashes_txt.png)

## Preservation

Both files are set to read-only, so no tool can change them by mistake. The disk image is never mounted: The Sleuth Kit reads it directly, and every extracted file is written to the work folder.

![Evidence set to read-only](captures/10_chmod_444_lecture_seule.png)

At the end of the analysis the hashes are computed again. They are still identical to hashes.txt: the evidence was not changed.

![Final check: same MD5, still read-only](captures/11_hash_final.png)
