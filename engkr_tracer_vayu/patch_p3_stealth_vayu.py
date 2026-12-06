#!/usr/bin/env python3
"""
patch_p3_stealth_vayu.py - Idempotent, fail-fast Phase P3 Kernel Hooks & SUSFS Fixes
Target: Android Linux 4.14.357-openela (Xiaomi Poco X3 Pro / vayu, SM8150)
Compatible with AnymoreProject/android_kernel_vayu branches: 16-ksu, 16-miui-ksu, 17-ksu, 17.

Scope:
  1. fs/statfs.c          : /data superblock STATFS f_fsid hook via engkr_spoof_statfs_fsid()
                            (covers both statfs_by_dentry and SUSFS v2.3+ susfs_statfs_by_dentry)
  2. include/linux/susfs.h: Fix KSTAT_SPOOF_CTIME_TV_SEC typo (1 < 8) -> (1 << 8) if present
  3. fs/fs-writeback.c    : Widen `dirty` from `unsigned` (32-bit) to `unsigned long` (64-bit)
                            so `~dirty` does not zero-extend and clear upper SUSFS bits in `inode->i_state`
  4. net/core/neighbour.c : RTM_GETNEIGH NDA_LLADDR gateway MAC hook via engkr_spoof_neigh_lladdr()
  5. net/ipv4/arp.c       : SIOCGARP & /proc/<pid>/net/arp gateway MAC hook matching RTM_GETNEIGH
"""

import argparse
import os
import sys


def read_text(path):
    with open(path, "r", encoding="utf-8", errors="strict") as f:
        return f.read()


def write_text(path, content, dry_run):
    if dry_run:
        return
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(content)


def ensure_include(content, rel_path):
    inc = "#include <linux/engkr_tracer.h>"
    if inc in content:
        return content, False
    lines = content.splitlines(keepends=True)
    for idx, line in enumerate(lines):
        if line.startswith("#include "):
            lines.insert(idx + 1, inc + "\n")
            return "".join(lines), True
    print(f"[-] FATAL: Could not find any #include line in {rel_path}")
    sys.exit(1)


def inject_exact(content, anchor, replacement, marker, rel_path, hook_name, optional=False):
    if marker in content:
        print(f"[=] Already patched {rel_path} ({hook_name})")
        return content, False
    count = content.count(anchor)
    if count == 0 and optional:
        print(f"[~] Optional anchor absent in {rel_path} ({hook_name}) — skipped")
        return content, False
    if count != 1:
        print(
            f"[-] FATAL: Anchor mismatch in {rel_path} ({hook_name}): "
            f"expected 1 match, found {count}"
        )
        sys.exit(1)
    new_content = content.replace(anchor, replacement, 1)
    print(f"[+] Patched {rel_path} ({hook_name})")
    return new_content, True


def patch_file(kernel_dir, rel_path, patches, dry_run, add_include=False, optional_file=False):
    full_path = os.path.join(kernel_dir, rel_path)
    if not os.path.isfile(full_path):
        if optional_file:
            print(f"[~] Optional file absent: {rel_path} — skipped")
            return
        print(f"[-] FATAL: File not found: {full_path}")
        sys.exit(1)

    content = read_text(full_path)
    changed = False

    if add_include:
        content, inc_changed = ensure_include(content, rel_path)
        changed = changed or inc_changed

    for item in patches:
        if len(item) == 5:
            anchor, replacement, marker, hook_name, opt = item
        else:
            anchor, replacement, marker, hook_name = item
            opt = False
        content, did = inject_exact(
            content, anchor, replacement, marker, rel_path, hook_name, optional=opt
        )
        changed = changed or did

    if changed:
        write_text(full_path, content, dry_run)


def main():
    parser = argparse.ArgumentParser(
        description="Apply Phase P3 kernel hooks and SUSFS 64-bit fixes on vayu Linux 4.14"
    )
    parser.add_argument(
        "--kernel-dir",
        default=".",
        help="Path to kernel source root (default: current directory)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate all anchors without modifying any files",
    )
    args = parser.parse_args()

    kernel_dir = os.path.abspath(args.kernel_dir)
    if args.dry_run:
        print(f"[*] DRY-RUN mode against vayu kernel tree: {kernel_dir}")

    # 1. fs/statfs.c -> engkr_spoof_statfs_fsid() in statfs_by_dentry() + optional susfs_statfs_by_dentry()
    patch_file(
        kernel_dir,
        "fs/statfs.c",
        [
            (
                "\tretval = dentry->d_sb->s_op->statfs(dentry, buf);\n"
                "\tif (retval == 0 && buf->f_frsize == 0)\n"
                "\t\tbuf->f_frsize = buf->f_bsize;\n"
                "\treturn retval;\n",
                "\tretval = dentry->d_sb->s_op->statfs(dentry, buf);\n"
                "\tif (retval == 0) {\n"
                "\t\tif (buf->f_frsize == 0)\n"
                "\t\t\tbuf->f_frsize = buf->f_bsize;\n"
                "\t\tengkr_spoof_statfs_fsid(dentry, buf);\n"
                "\t}\n"
                "\treturn retval;\n",
                "\t\tengkr_spoof_statfs_fsid(dentry, buf);\n\t}\n\treturn retval;\n}\n",
                "statfs_by_dentry",
                False,
            ),
            (
                "\tretval = dentry->d_sb->s_op->statfs(dentry, buf);\n"
                "bypass_orig_flow:\n"
                "\tif (retval == 0 && buf->f_frsize == 0)\n"
                "\t\tbuf->f_frsize = buf->f_bsize;\n"
                "\treturn retval;\n",
                "\tretval = dentry->d_sb->s_op->statfs(dentry, buf);\n"
                "bypass_orig_flow:\n"
                "\tif (retval == 0) {\n"
                "\t\tif (buf->f_frsize == 0)\n"
                "\t\t\tbuf->f_frsize = buf->f_bsize;\n"
                "\t\tengkr_spoof_statfs_fsid(dentry, buf);\n"
                "\t}\n"
                "\treturn retval;\n",
                "bypass_orig_flow:\n\tif (retval == 0) {\n\t\tif (buf->f_frsize == 0)\n\t\t\tbuf->f_frsize = buf->f_bsize;\n\t\tengkr_spoof_statfs_fsid(dentry, buf);",
                "susfs_statfs_by_dentry",
                True,
            ),
        ],
        args.dry_run,
        add_include=True,
    )

    # 2. include/linux/susfs.h -> fix KSTAT_SPOOF_CTIME_TV_SEC (1 < 8) -> (1 << 8) if present (16-ksu has this bug!)
    patch_file(
        kernel_dir,
        "include/linux/susfs.h",
        [
            (
                "#define KSTAT_SPOOF_CTIME_TV_SEC (1 < 8)\n",
                "#define KSTAT_SPOOF_CTIME_TV_SEC (1 << 8)\n",
                "#define KSTAT_SPOOF_CTIME_TV_SEC (1 << 8)",
                "KSTAT_SPOOF_CTIME_TV_SEC",
                True,
            ),
        ],
        args.dry_run,
        add_include=False,
        optional_file=True,
    )

    # 3. fs/fs-writeback.c -> preserve upper 64-bit SUSFS AS_FLAGS_* bits in inode->i_state
    patch_file(
        kernel_dir,
        "fs/fs-writeback.c",
        [
            (
                "__writeback_single_inode(struct inode *inode, struct writeback_control *wbc)\n"
                "{\n"
                "\tstruct address_space *mapping = inode->i_mapping;\n"
                "\tlong nr_to_write = wbc->nr_to_write;\n"
                "\tunsigned dirty;\n"
                "\tint ret;\n",
                "__writeback_single_inode(struct inode *inode, struct writeback_control *wbc)\n"
                "{\n"
                "\tstruct address_space *mapping = inode->i_mapping;\n"
                "\tlong nr_to_write = wbc->nr_to_write;\n"
                "\tunsigned long dirty;\n"
                "\tint ret;\n",
                "\tunsigned long dirty;\n\tint ret;\n\n\tWARN_ON(!(inode->i_state & I_SYNC));",
                "writeback_dirty_64bit_preserve",
                False,
            ),
        ],
        args.dry_run,
        add_include=False,
    )

    # 4. net/core/neighbour.c -> engkr_spoof_neigh_lladdr() inside neigh_fill_info()
    patch_file(
        kernel_dir,
        "net/core/neighbour.c",
        [
            (
                "\tif (neigh->nud_state & NUD_VALID) {\n"
                "\t\tchar haddr[MAX_ADDR_LEN];\n"
                "\n"
                "\t\tneigh_ha_snapshot(haddr, neigh, neigh->dev);\n"
                "\t\tif (nla_put(skb, NDA_LLADDR, neigh->dev->addr_len, haddr) < 0) {\n",
                "\tif (neigh->nud_state & NUD_VALID) {\n"
                "\t\tchar haddr[MAX_ADDR_LEN];\n"
                "\n"
                "\t\tneigh_ha_snapshot(haddr, neigh, neigh->dev);\n"
                "\t\tengkr_spoof_neigh_lladdr(skb, (u8 *)haddr, neigh->dev->addr_len);\n"
                "\t\tif (nla_put(skb, NDA_LLADDR, neigh->dev->addr_len, haddr) < 0) {\n",
                "engkr_spoof_neigh_lladdr(",
                "neigh_fill_info",
                False,
            ),
        ],
        args.dry_run,
        add_include=True,
    )

    # 5. net/ipv4/arp.c -> SIOCGARP & /proc/<pid>/net/arp
    patch_file(
        kernel_dir,
        "net/ipv4/arp.c",
        [
            (
                "\t\tif (!(neigh->nud_state & NUD_NOARP)) {\n"
                "\t\t\tread_lock_bh(&neigh->lock);\n"
                "\t\t\tmemcpy(r->arp_ha.sa_data, neigh->ha, dev->addr_len);\n"
                "\t\t\tr->arp_flags = arp_state_to_flags(neigh);\n"
                "\t\t\tread_unlock_bh(&neigh->lock);\n",
                "\t\tif (!(neigh->nud_state & NUD_NOARP)) {\n"
                "\t\t\tread_lock_bh(&neigh->lock);\n"
                "\t\t\tmemcpy(r->arp_ha.sa_data, neigh->ha, dev->addr_len);\n"
                "\t\t\tr->arp_flags = arp_state_to_flags(neigh);\n"
                "\t\t\tread_unlock_bh(&neigh->lock);\n"
                "\t\t\tif ((r->arp_flags & ATF_COM) && dev->addr_len == 6)\n"
                "\t\t\t\tengkr_spoof_arp_raw((u8 *)r->arp_ha.sa_data, 6);\n",
                "engkr_spoof_arp_raw(",
                "arp_req_get_siocgarp",
                False,
            ),
            (
                "static void arp_format_neigh_entry(struct seq_file *seq,\n"
                "\t\t\t\t   struct neighbour *n)\n"
                "{\n"
                "\tchar hbuffer[HBUFFERLEN];\n"
                "\tint k, j;\n"
                "\tchar tbuf[16];\n"
                "\tstruct net_device *dev = n->dev;\n"
                "\tint hatype = dev->type;\n",
                "static void arp_format_neigh_entry(struct seq_file *seq,\n"
                "\t\t\t\t   struct neighbour *n)\n"
                "{\n"
                "\tchar hbuffer[HBUFFERLEN];\n"
                "\tint k, j;\n"
                "\tchar tbuf[16];\n"
                "\tstruct net_device *dev = n->dev;\n"
                "\tint hatype = dev->type;\n"
                "\tu8 ha_chk[6];\n"
                "\tint ha_len = 0;\n"
                "\tunsigned int arp_flags;\n",
                "\tint ha_len = 0;\n\tunsigned int arp_flags;",
                "arp_format_neigh_entry_locals",
                False,
            ),
            (
                "\tsprintf(tbuf, \"%pI4\", n->primary_key);\n"
                "\tseq_printf(seq, \"%-16s 0x%-10x0x%-10x%-17s     *        %s\\n\",\n"
                "\t\t   tbuf, hatype, arp_state_to_flags(n), hbuffer, dev->name);\n"
                "\tread_unlock(&n->lock);\n",
                "\tsprintf(tbuf, \"%pI4\", n->primary_key);\n"
                "\tarp_flags = arp_state_to_flags(n);\n"
                "\tif (dev->addr_len == 6 && (arp_flags & ATF_COM) &&\n"
                "\t    hatype != ARPHRD_AX25 && hatype != ARPHRD_NETROM) {\n"
                "\t\tmemcpy(ha_chk, n->ha, 6);\n"
                "\t\tha_len = 6;\n"
                "\t}\n"
                "\tread_unlock(&n->lock);\n"
                "\tif (ha_len == 6)\n"
                "\t\tengkr_spoof_arp_hbuf(ha_chk, hbuffer, sizeof(hbuffer));\n"
                "\tseq_printf(seq, \"%-16s 0x%-10x0x%-10x%-17s     *        %s\\n\",\n"
                "\t\t   tbuf, hatype, arp_flags, hbuffer, dev->name);\n",
                "engkr_spoof_arp_hbuf(",
                "arp_format_neigh_entry_spoof",
                False,
            ),
        ],
        args.dry_run,
        add_include=True,
    )

    mode = "DRY-RUN PASSED" if args.dry_run else "PATCHING COMPLETE"
    print(f"\n[OK] Phase P3 vayu 4.14 kernel patch {mode}: all anchors verified.")


if __name__ == "__main__":
    main()
