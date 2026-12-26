#!/usr/bin/env python3
"""Patch a RapidFi .img or .img.gz with a signed .rfu payload.

The firmware images store the root filesystem as squashfs at the start of
partition 2 (not an ext4 root). Board boot partitions are FAT16 or ext2.
This script extracts that squashfs, copies the .rfu root/ files into it,
applies the image-safe migrate steps (splash binary + boot links), rebuilds
squashfs with the original compression, and keeps any appended metadata.
"""
import argparse
import gzip
import hashlib
import io
import json
import os
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path


def run(cmd, **kw):
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kw)
    if p.returncode != 0:
        raise RuntimeError(
            "command failed (%s): %s\n%s"
            % (p.returncode, " ".join(cmd), (p.stderr or p.stdout).decode("utf-8", "replace")[-2000:])
        )
    return p


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def blake2b_256(data):
    return hashlib.blake2b(data, digest_size=32).hexdigest()


def parse_rfu(path):
    data = Path(path).read_bytes()
    if data[:8] != b"RFUPD1\n\0":
        raise RuntimeError("not a RapidFi .rfu (bad magic)")
    hl = int.from_bytes(data[8:12], "big")
    header = json.loads(data[12 : 12 + hl])
    if header.get("kind") != "rapidfi-update" or int(header.get("format", 0)) != 1:
        raise RuntimeError("unsupported .rfu header")
    plen = int(header["payload"]["size"])
    payload = data[12 + hl : 12 + hl + plen]
    if len(payload) != plen:
        raise RuntimeError("truncated .rfu payload")
    if blake2b_256(payload) != header["payload"]["b2"]:
        raise RuntimeError(".rfu payload hash mismatch")
    files = {}
    for item in header.get("files", []):
        files[item["path"]] = item
    return header, payload, files


def find_squashfs(img):
    data_len = os.path.getsize(img)
    with open(img, "rb") as f:
        # Prefer the start of partition 2 when it is squashfs.
        f.seek(0)
        mbr = f.read(512)
        candidates = []
        if len(mbr) == 512 and mbr[510:512] == b"\x55\xaa":
            # GPT?
            f.seek(512)
            gpt = f.read(8)
            if gpt == b"EFI PART":
                f.seek(512)
                hdr = f.read(92)
                part_lba = struct.unpack_from("<Q", hdr, 72)[0]
                num = struct.unpack_from("<I", hdr, 80)[0]
                entsz = struct.unpack_from("<I", hdr, 84)[0]
                f.seek(part_lba * 512)
                entries = f.read(num * entsz)
                parts = []
                for i in range(num):
                    ent = entries[i * entsz : (i + 1) * entsz]
                    if ent[:16] == b"\x00" * 16:
                        continue
                    first = struct.unpack_from("<Q", ent, 32)[0]
                    last = struct.unpack_from("<Q", ent, 40)[0]
                    parts.append((first, last))
                parts.sort()
                if len(parts) >= 2:
                    candidates.append(parts[1][0] * 512)
            else:
                parts = []
                for i in range(4):
                    off = 446 + i * 16
                    ptype = mbr[off + 4]
                    start = struct.unpack_from("<I", mbr, off + 8)[0]
                    size = struct.unpack_from("<I", mbr, off + 12)[0]
                    if ptype and size:
                        parts.append((start, size, ptype))
                if len(parts) >= 2:
                    candidates.append(parts[1][0] * 512)
        for off in candidates:
            f.seek(off)
            if f.read(4) == b"hsqs":
                return off
        # scan
        f.seek(0)
        blob = f.read()
    j = blob.find(b"hsqs")
    if j < 0:
        raise RuntimeError("no squashfs root filesystem found in image")
    return j


def squash_info(img, off):
    with open(img, "rb") as f:
        f.seek(off)
        sb = f.read(96)
    if sb[:4] != b"hsqs":
        raise RuntimeError("squashfs magic missing")
    block_size = struct.unpack_from("<I", sb, 12)[0]
    compression = struct.unpack_from("<H", sb, 20)[0]
    bytes_used = struct.unpack_from("<Q", sb, 40)[0]
    flags = struct.unpack_from("<H", sb, 24)[0]
    comp = {1: "gzip", 2: "lzma", 3: "lzo", 4: "xz", 5: "lz4", 6: "zstd"}.get(compression, "xz")
    return {"block_size": block_size, "compression": comp, "bytes_used": bytes_used, "flags": flags}


def detect_bcj(img, off):
    p = subprocess.run(["unsquashfs", "-s", "-o", str(off), img], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    text = (p.stdout or "") + (p.stderr or "")
    for name in ("arm", "x86", "armthumb"):
        if "Filters selected: " + name in text:
            return name
    return None


def elf_arch(path):
    with open(path, "rb") as f:
        hdr = f.read(20)
    if hdr[:4] != b"\x7fELF":
        return "unknown"
    ei_class = hdr[4]
    machine = struct.unpack_from("<H", hdr, 18)[0]
    if machine == 40:
        return "arm"
    if machine == 62:
        return "x86_64"
    if machine == 183:
        return "aarch64"
    return "elf-%d-%d" % (ei_class, machine)


def safe_join(root, rel):
    rel = rel.lstrip("/")
    dest = os.path.normpath(os.path.join(root, rel))
    root_n = os.path.normpath(root)
    if dest != root_n and not dest.startswith(root_n + os.sep):
        raise RuntimeError("path escapes root: " + rel)
    return dest


def extract_payload(payload, dest):
    os.makedirs(dest, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:*") as tar:
        for m in tar.getmembers():
            name = m.name
            if name.startswith("/") or ".." in Path(name).parts:
                raise RuntimeError("unsafe tar path: " + name)
            try:
                tar.extract(m, dest, filter="data")
            except TypeError:
                tar.extract(m, dest)


def apply_payload(rootfs, pkg, header_files):
    src_root = os.path.join(pkg, "root")
    if not os.path.isdir(src_root):
        raise RuntimeError(".rfu payload has no root/ directory")
    applied = []
    for dirpath, dirnames, filenames in os.walk(src_root):
        for fn in filenames:
            src = os.path.join(dirpath, fn)
            rel = os.path.relpath(src, src_root)
            dest = safe_join(rootfs, rel)
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            if os.path.lexists(dest) and not os.path.isdir(dest):
                os.remove(dest)
            if os.path.islink(src):
                os.symlink(os.readlink(src), dest)
            else:
                shutil.copy2(src, dest)
                mode = stat.S_IMODE(os.stat(src).st_mode)
                os.chmod(dest, mode)
            applied.append("/" + rel.replace(os.sep, "/"))
    # Image-safe part of migrate/10-fullsys.sh: place splash helper.
    splash_src = os.path.join(src_root, "usr/share/jktech/fullsys/jktech-splash")
    splash_dst = os.path.join(rootfs, "usr/sbin/jktech-splash")
    if os.path.isfile(splash_src):
        if (not os.path.isfile(splash_dst)) or Path(splash_src).read_bytes() != Path(splash_dst).read_bytes():
            os.makedirs(os.path.dirname(splash_dst), exist_ok=True)
            if os.path.lexists(splash_dst):
                os.remove(splash_dst)
            shutil.copy2(splash_src, splash_dst)
            os.chmod(splash_dst, 0o755)
    # Boot links that a fresh image already has; add only if missing.
    rc = os.path.join(rootfs, "etc/rc.d")
    if os.path.isdir(rc):
        wanted = [("S94", "K10", "jktech-splash"), ("S96", "K10", "pisowifi"), ("S99", "K10", "jktech-manager")]
        existing = os.listdir(rc)
        for sname, kname, svc in wanted:
            if not any(n.startswith("S") and n.endswith(svc) for n in existing):
                link = os.path.join(rc, sname + svc)
                if not os.path.lexists(link):
                    os.symlink("../init.d/" + svc, link)
            if not os.path.lexists(os.path.join(rc, kname + svc)) and not any(
                n.startswith("K") and n.endswith(svc) for n in existing
            ):
                os.symlink("../init.d/" + svc, os.path.join(rc, kname + svc))
    # Verify listed files.
    bad = []
    for path, meta in header_files.items():
        dest = safe_join(rootfs, path)
        if not os.path.isfile(dest):
            bad.append(path + " missing")
            continue
        data = Path(dest).read_bytes()
        if len(data) != int(meta["size"]):
            bad.append(path + " size")
            continue
        if blake2b_256(data) != meta["b2"]:
            bad.append(path + " hash")
            continue
        want_mode = int(str(meta.get("mode", "644")), 8)
        got_mode = stat.S_IMODE(os.stat(dest).st_mode)
        if got_mode != want_mode:
            os.chmod(dest, want_mode)
    if bad:
        raise RuntimeError("payload verification failed: " + ", ".join(bad[:8]))
    return applied


def rebuild_squash(rootfs, out_sq, info, bcj):
    cmd = [
        "mksquashfs",
        rootfs,
        out_sq,
        "-comp",
        info["compression"],
        "-b",
        str(info["block_size"]),
        "-noappend",
        "-all-root",
        "-no-xattrs",
        "-no-progress",
    ]
    if info["compression"] == "xz" and bcj:
        cmd += ["-Xbcj", bcj]
    run(cmd)


def read_version(rootfs):
    p = os.path.join(rootfs, "usr/share/jktech/VERSION")
    if not os.path.isfile(p):
        return ""
    return Path(p).read_text().strip()


def check_boot_fs(img):
    """Run e2fsck -fn on an ext boot partition when present. FAT boot is left alone."""
    with open(img, "rb") as f:
        mbr = f.read(512)
    starts = []
    if mbr[510:512] == b"\x55\xaa":
        f = open(img, "rb")
        f.seek(512)
        if f.read(8) == b"EFI PART":
            f.seek(512)
            hdr = f.read(92)
            part_lba = struct.unpack_from("<Q", hdr, 72)[0]
            num = struct.unpack_from("<I", hdr, 80)[0]
            entsz = struct.unpack_from("<I", hdr, 84)[0]
            f.seek(part_lba * 512)
            entries = f.read(num * entsz)
            for i in range(num):
                ent = entries[i * entsz : (i + 1) * entsz]
                if ent[:16] == b"\x00" * 16:
                    continue
                first = struct.unpack_from("<Q", ent, 32)[0]
                last = struct.unpack_from("<Q", ent, 40)[0]
                starts.append((first * 512, (last - first + 1) * 512))
        else:
            for i in range(4):
                off = 446 + i * 16
                ptype = mbr[off + 4]
                start = struct.unpack_from("<I", mbr, off + 8)[0]
                size = struct.unpack_from("<I", mbr, off + 12)[0]
                if ptype and size:
                    starts.append((start * 512, size * 512))
        f.close()
    results = []
    for off, size in starts:
        with open(img, "rb") as f:
            f.seek(off + 0x438)
            magic = f.read(2)
        if magic != b"\x53\xef":
            continue
        with tempfile.NamedTemporaryFile(delete=False) as tmp:
            part = tmp.name
        try:
            with open(img, "rb") as src, open(part, "wb") as dst:
                src.seek(off)
                left = size
                while left > 0:
                    chunk = src.read(min(left, 1 << 20))
                    if not chunk:
                        break
                    dst.write(chunk)
                    left -= len(chunk)
            p = subprocess.run(["e2fsck", "-fn", part], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            results.append({"offset": off, "rc": p.returncode, "out": (p.stdout + p.stderr)[-500:]})
            text = p.stdout + p.stderr
            # OpenWrt kernel ext2 boot partitions ship with this benign bitmap padding warning.
            benign = p.returncode in (0, 4) and "Padding at end of inode bitmap is not set" in text and "WARNING: Filesystem still has errors" in text
            if p.returncode != 0 and not benign:
                raise RuntimeError("e2fsck failed on boot partition at %d: %s" % (off, text[-400:]))
            if benign:
                results[-1]["note"] = "pre-existing inode bitmap padding warning"
        finally:
            os.unlink(part)
    return results


def gunzip_to(src, dst):
    with gzip.open(src, "rb") as f, open(dst, "wb") as o:
        shutil.copyfileobj(f, o, 1 << 20)


def gzip_pigz(src, dst):
    with open(dst, "wb") as o:
        p = subprocess.run(["pigz", "-6", "-c", src], stdout=o, stderr=subprocess.PIPE)
    if p.returncode != 0:
        raise RuntimeError("pigz failed: " + p.stderr.decode("utf-8", "replace"))


def patch_image(img_path, rfu_path, out_path, expect_arch=None):
    header, payload, header_files = parse_rfu(rfu_path)
    target_version = header["version"]
    rfu_arch = header.get("arch", "")
    work = tempfile.mkdtemp(prefix="rfimg-")
    try:
        raw = os.path.join(work, "disk.img")
        gz_in = str(img_path).endswith(".gz")
        if gz_in:
            gunzip_to(img_path, raw)
        else:
            shutil.copyfile(img_path, raw)
        sq_off = find_squashfs(raw)
        info = squash_info(raw, sq_off)
        bcj = detect_bcj(raw, sq_off)
        rootfs = os.path.join(work, "rootfs")
        run(["unsquashfs", "-q", "-o", str(sq_off), "-d", rootfs, raw])
        mgr = os.path.join(rootfs, "usr/sbin/jktech-manager")
        arch = elf_arch(mgr) if os.path.isfile(mgr) else "unknown"
        before = read_version(rootfs)
        if expect_arch and arch != expect_arch:
            raise RuntimeError("image arch %s != expected %s" % (arch, expect_arch))
        if arch == "aarch64":
            raise RuntimeError(
                "aarch64 image: GitHub publishes only arm and x86_64 .rfu packages, so this image was not patched"
            )
        if rfu_arch and arch != rfu_arch:
            raise RuntimeError("refusing to apply %s .rfu to %s image" % (rfu_arch, arch))
        pkg = os.path.join(work, "pkg")
        extract_payload(payload, pkg)
        apply_payload(rootfs, pkg, header_files)
        after = read_version(rootfs)
        if after != target_version:
            raise RuntimeError("version after patch is %r, expected %r" % (after, target_version))
        new_sq = os.path.join(work, "new.sq")
        rebuild_squash(rootfs, new_sq, info, bcj)
        # verify rebuilt squashfs
        chk = os.path.join(work, "chk")
        run(["unsquashfs", "-q", "-d", chk, new_sq])
        if read_version(chk) != target_version:
            raise RuntimeError("rebuilt squashfs version mismatch")
        for rel in ("usr/sbin/jktech-manager", "usr/sbin/pisowifi"):
            a = os.path.join(rootfs, rel)
            b = os.path.join(chk, rel)
            if not os.path.isfile(b) or sha256_file(a) != sha256_file(b):
                raise RuntimeError("rebuilt squashfs lost " + rel)
            if elf_arch(b) != arch:
                raise RuntimeError("binary arch changed for " + rel)
        if not os.path.exists(os.path.join(chk, "dev/console")):
            raise RuntimeError("rebuilt squashfs lost /dev/console")

        new_sq_file = Path(new_sq).read_bytes()
        new_used = int(squash_info(new_sq, 0)["bytes_used"])
        new_sq_bytes = new_sq_file[:new_used]
        with open(raw, "rb") as f:
            disk = f.read()
        used = int(info["bytes_used"])
        prefix = disk[:sq_off]
        trailer = disk[sq_off + used :]
        if new_used <= used:
            body = new_sq_bytes + (b"\x00" * (used - new_used)) + trailer
        else:
            growth = new_used - used
            pad = 0
            while pad < len(trailer) and trailer[pad] == 0:
                pad += 1
            # Full-disk images keep zero padding after squashfs. Consume that padding
            # so the image size and any trailing GPT/metadata stay in place.
            padded_disk = len(trailer) > 1024 * 1024 and pad > growth
            if padded_disk:
                body = new_sq_bytes + trailer[growth:]
            else:
                # Truncated board images append sysupgrade metadata right after squashfs.
                body = new_sq_bytes + trailer
        patched = os.path.join(work, "patched.img")
        with open(patched, "wb") as f:
            f.write(prefix)
            f.write(body)
        # root squashfs still readable
        new_off = find_squashfs(patched)
        if new_off != sq_off:
            raise RuntimeError("squashfs offset changed")
        fsck = check_boot_fs(patched)
        out_path = str(out_path)
        if out_path.endswith(".gz"):
            gzip_pigz(patched, out_path)
            # gzip integrity
            run(["gzip", "-t", out_path])
        else:
            shutil.copyfile(patched, out_path)
        return {
            "arch": arch,
            "version_before": before,
            "version_after": target_version,
            "squashfs_offset": sq_off,
            "squashfs_bytes_before": used,
            "squashfs_bytes_after": new_used,
            "boot_fsck": fsck,
            "sha256": sha256_file(out_path),
            "size_bytes": os.path.getsize(out_path),
            "output": out_path,
        }
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--image", required=True)
    ap.add_argument("--rfu", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--expect-arch", default=None)
    args = ap.parse_args()
    if os.geteuid() != 0:
        # device nodes inside squashfs require root to extract and rebuild
        os.execvp("sudo", ["sudo", "-E", sys.executable, os.path.abspath(__file__), *sys.argv[1:]])
    result = patch_image(args.image, args.rfu, args.out, args.expect_arch)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
