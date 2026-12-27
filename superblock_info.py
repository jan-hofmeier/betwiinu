#!/usr/bin/env python3

import argparse
import os
import sys
from slctools.nand import *
from slctools.boot1 import BOOT1_SLOT_BLOCKS, BOOT1_SLOT_CLUSTERS

def _fat_entry_letter(val):
    if val == FAT_CLUSTER_LAST:
        return "E"
    if val == FAT_CLUSTER_RESERVED:
        return "R"
    if val == FAT_CLUSTER_BAD:
        return "B"
    if val == FAT_CLUSTER_EMPTY:
        return "F"
    if val < 0xFFF0:
        return "C"
    return "?"


def _collect_file_owners(entry, owners, basename_only=False):
    if entry.is_file():
        label = entry.name if basename_only else f"{entry.path}{entry.name}"
        for c in entry.get_cluster_chain():
            owners[c] = label
    else:
        for child in entry.children():
            _collect_file_owners(child, owners, basename_only=basename_only)


def build_cluster_owners(root_entry, basename_only=False, num_super=NUM_SUPER):
    """Map each allocated cluster index to its owner (boot1, superblock, or file path)."""
    owners = {}
    for block in BOOT1_SLOT_BLOCKS:
        first = block * BOOT1_SLOT_CLUSTERS
        for c in range(first, first + BOOT1_SLOT_CLUSTERS):
            owners[c] = "boot1"

    super_start = TOTAL_CLUSTER - num_super * CLUSTER_PER_SUPER
    for c in range(super_start, TOTAL_CLUSTER):
        owners[c] = "superblock"

    _collect_file_owners(root_entry, owners, basename_only=basename_only)
    return owners


def _cluster_owner_label(val, cluster, owners):
    if cluster in owners:
        return owners[cluster]
    if val == FAT_CLUSTER_RESERVED:
        return "reserved"
    if val == FAT_CLUSTER_BAD:
        return "bad"
    if val == FAT_CLUSTER_EMPTY:
        return "free"
    return "unreferenced"


def print_fat(fat, owners=None):
    num_clusters = len(fat.table) // 2
    clusters_per_block = 8
    for start_cluster in range(0, num_clusters, clusters_per_block):
        block = start_cluster // clusters_per_block
        entries = []
        for c in range(start_cluster, min(start_cluster + clusters_per_block, num_clusters)):
            val = fat.get_cluster_entry(c)
            entry = f"{val:04x}:{_fat_entry_letter(val)}"
            if owners is not None:
                entry += f"({ _cluster_owner_label(val, c, owners) })"
            entries.append(entry)
        print(f"Block {block:04x} (Cluster {start_cluster:04x}): " + " ".join(entries))


def extract_file(nand, entry, output_path):
    entry_full_path = f"{entry.path}{entry.name}"
    print(f"Extracting file: {entry_full_path} ({entry.size} bytes) -> {output_path}")
    parent_dir = os.path.dirname(output_path)
    if parent_dir:
        os.makedirs(parent_dir, exist_ok=True)

    clusters = entry.get_cluster_chain()
    bytes_left = entry.size
    bad_hmacs = 0
    with open(output_path, "wb") as f:
        for i, cluster in enumerate(clusters):
            if entry.name == "scfm.img":
                data = nand.get_cluster(cluster)
            else:
                data = nand.decrypt_cluster(cluster)
                if entry.calc_hmac(nand, i, data) != nand.get_cluster_hmac(cluster):
                    bad_hmacs += 1
            if bytes_left < len(data):
                data = data[:bytes_left]
            f.write(data)
            bytes_left -= len(data)
            if bytes_left <= 0:
                break
    if bad_hmacs:
        print(f"Warning: {entry_full_path}: {bad_hmacs} cluster(s) with a wrong HMAC, IOSU will refuse to read them")
    return 1

def extract_directory(nand, entry, output_dir):
    entry_full_path = f"{entry.path}{entry.name}" or "/"
    print(f"Extracting folder: {entry_full_path} -> {output_dir}")
    os.makedirs(output_dir, exist_ok=True)
    file_count = 0
    dir_count = 1
    for child in entry.children():
        child_out = os.path.join(output_dir, child.name)
        if child.is_file():
            file_count += extract_file(nand, child, child_out)
        else:
            sub_files, sub_dirs = extract_directory(nand, child, child_out)
            file_count += sub_files
            dir_count += sub_dirs
    return file_count, dir_count

def extract_boot1(nand, output_path):
    print(f"Extracting boot1 -> {output_path}")
    try:
        version, image = read_boot1(nand)
    except ValueError as e:
        print(f"Error: {e}")
        sys.exit(1)
    parent_dir = os.path.dirname(output_path)
    if parent_dir:
        os.makedirs(parent_dir, exist_ok=True)
    with open(output_path, "wb") as f:
        f.write(image)
    print(f"Wrote boot1 v{version} ({len(image)} bytes)")

ISFSHAX_GENERATION_FIRST = 0xffff7fff
ISFSHAX_MAGIC = b"HAXX"
ISFSHAX_INFO_OFFSET = 0x3FFEC  # after header, FAT and FST

def find_isfshax_slots(nand):
    """Superblock slots used by isfshax. isfshax marks them bad in the FAT to
    keep IOSU away, so they aren't really bad - unless isfshax itself flagged
    one as bad in its info structure."""
    start = TOTAL_CLUSTER - NUM_SUPER * CLUSTER_PER_SUPER
    for slot in range(NUM_SUPER):
        cluster = start + slot * CLUSTER_PER_SUPER
        header = nand.get_cluster(cluster)
        if header[:4] != b"SFS!" or struct.unpack(">I", header[4:8])[0] < ISFSHAX_GENERATION_FIRST:
            continue
        info = read_superblock(nand, cluster)[ISFSHAX_INFO_OFFSET:ISFSHAX_INFO_OFFSET + 8]
        if info[:4] == ISFSHAX_MAGIC:
            # isfshax_slot: bad (bit 7), ecc_correctable (bit 6), slot (bits 0-5)
            used = {s & 0x3f for s in info[4:8] if not s & 0x80}
            print(f"isfshax found, its superblock slots {sorted(used)} are not counted as bad")
            return used
    return set()

def find_fat_bad_blocks(nand):
    """Blocks with clusters marked bad in the FAT of the newest superblock
    (e.g. found bad by IOSU at runtime), excluding isfshax's slots."""
    try:
        superblock = SFFS(read_superblock(nand, find_newest_superblock(nand)))
    except ValueError:
        print("No SFFS superblock found (chip not used in a Wii U yet?), only checking spare markers")
        return set()
    start = TOTAL_CLUSTER - NUM_SUPER * CLUSTER_PER_SUPER
    isfshax_clusters = {start + slot * CLUSTER_PER_SUPER + i
                        for slot in find_isfshax_slots(nand) for i in range(CLUSTER_PER_SUPER)}
    return {c // 8 for c in range(TOTAL_CLUSTER)
            if superblock.fat.get_cluster_entry(c) == FAT_CLUSTER_BAD and c not in isfshax_clusters}

def extract_bad_blocks(nand, output_path):
    print(f"Scanning for bad blocks -> {output_path}")
    num_blocks = int(getattr(nand, "blocks", 4096))
    spare_bad = {block for block in range(num_blocks) if nand.is_bad_block(block)}
    fat_bad = find_fat_bad_blocks(nand)

    parent_dir = os.path.dirname(output_path)
    if parent_dir:
        os.makedirs(parent_dir, exist_ok=True)
    with open(output_path, "w") as f:
        f.write("# Bad blocks list extracted from SLC image\n")
        for block in sorted(spare_bad | fat_bad):
            source = " ".join(name for name, s in (("spare", spare_bad), ("FAT", fat_bad)) if block in s)
            f.write(f"0x{block:04X}  # {source}\n")
    print(f"Found {len(spare_bad | fat_bad)} bad block(s): {len(spare_bad)} marked in spare, {len(fat_bad)} in FAT.")
    return len(spare_bad | fat_bad)

def find_entry_by_path(root_entry, target_path):
    cleaned = target_path.strip("/")
    if not cleaned:
        return root_entry
    parts = [p for p in cleaned.split("/") if p]
    curr = root_entry
    for part in parts:
        found = None
        for child in curr.children():
            if child.name == part:
                found = child
                break
        if not found:
            return None
        curr = found
    return curr

def find_entry_recursive(entry, target_name):
    if entry.name == target_name:
        return entry
    for child in entry.children():
        res = find_entry_recursive(child, target_name)
        if res:
            return res
    return None

def find_target_entry(root_entry, target_path):
    # 1. Try exact path match
    entry = find_entry_by_path(root_entry, target_path)
    if entry:
        return entry

    # 2. Fallback to recursive name match
    target_name = os.path.basename(target_path.strip("/"))
    if target_name:
        entry = find_entry_recursive(root_entry, target_name)
        if entry:
            return entry

    return None

def write_permissions(root_entry, output_path):
    """Writes mode/attr/uid/gid of every FST entry, so build_slc.py can repack
    the tree with exactly the metadata it had."""
    print(f"Writing FST metadata -> {output_path}")
    parent_dir = os.path.dirname(output_path)
    if parent_dir:
        os.makedirs(parent_dir, exist_ok=True)
    with open(output_path, "w") as f:
        f.write("# FST metadata extracted from SLC image: mode attr uid gid path\n")
        def walk(entry, path):
            f.write(f"0x{entry.mode:02x} 0x{entry.attr:02x} 0x{entry.uid:08x} 0x{entry.gid:04x} {path or '/'}\n")
            if not entry.is_file():
                for child in entry.children():
                    walk(child, f"{path}/{child.name}")
        walk(root_entry, "")

def main():
    parser = argparse.ArgumentParser(
        description="Inspect SFFS superblock and FAT information from a Wii U SLC image"
    )
    parser.add_argument("--image", "-i", default="input/SLC.RAW", help="Input SLC.RAW file (default: input/SLC.RAW)")
    parser.add_argument("--otp", "-k", default=None, help="OTP of the console the dump belongs to (default: input/otp.bin if it exists)")
    parser.add_argument("--owners", "-o", action="store_true", help="Print the FAT with what allocates each cluster (boot1, superblock, filename, reserved, etc.)")
    parser.add_argument("--basename", "-b", action="store_true", help="With --owners, print only the filename without the full path")

    args = parser.parse_args()

    otp_path = args.otp
    if otp_path is None and os.path.exists("input/otp.bin"):
        otp_path = "input/otp.bin"
    if not otp_path:
        print("Error: reading SFFS superblock/FAT requires --otp (or input/otp.bin).")
        sys.exit(1)

    print(f"Opening NAND image {args.image}...")
    nand = NANDFormatSpare(args.image)
    nand_type, magic, num_super = detect_nand_type(nand)
    print(f"Detected {nand_type} image ({num_super} superblocks, magic {magic!r})")

    print(f"Reading OTP keys from {otp_path}...")
    otp_key, otp_hmac = read_otp_keys(otp_path, is_slccmpt=(nand_type == "SLCCMPT"))
    nand.set_keys(otp_key, otp_hmac)

    print("Loading SFFS filesystem...")
    superblock_cluster = find_newest_superblock(nand, num_super=num_super, magic=magic)
    latest_superblock = SFFS(read_superblock(nand, superblock_cluster))
    root_entry = SFFS_entry(latest_superblock.fst, latest_superblock.fat, 0, "")

    if nand_type == "SLC" and find_isfshax_slots(nand):
        print("Warning: this SLC has isfshax. If the console relies on it, restore a repacked image only with the latest minute - it keeps the installed isfshax, older versions overwrite it and the console bricks.")

    print("FAT:")
    owners = build_cluster_owners(root_entry, basename_only=args.basename, num_super=num_super) if args.owners else None
    print_fat(latest_superblock.fat, owners=owners)

if __name__ == "__main__":
    main()
