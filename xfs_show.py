#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
XFS mount, log (xlog), CIL, AIL, and hang diagnostic inspector for pykdump.

Displays:
  - Mounted XFS filesystems, super_block frozen state, and mount/log/AIL opstates
  - XFS log (xlog) head/tail LSNs, log space usage, and reserve/write grant waiters
  - In-core log buffers (xlog_in_core) states and ic_force_wait / ic_write_wait waiters
  - CIL (xfs_cil) current/committing contexts and xc_commit_wait / xc_push_wait / xc_start_wait
  - AIL (xfs_ail) xfsaild task state, LSNs, item counts by type, and ail_empty waiters
  - Human-readable Interpretation: section (omit with --raw)
"""

from __future__ import print_function

import argparse
from collections import Counter
import sys

from pykdump.API import *
from LinuxDump.fs import getMount
from LinuxDump.Tasks import TaskTable, decode_waitq

VERSION = "xfs_show.py 0.1"

XLOG_ICLOG_STATES = {
    0: "ACTIVE",
    1: "WANT_SYNC",
    2: "SYNCING",
    3: "DONE_SYNC",
    4: "CALLBACK",
    5: "DIRTY",
}

# Common XFS log item types (fs/xfs/libxfs/xfs_log_format.h)
XFS_LI_NAMES = {
    0x123a: "XFS_LI_EFI",
    0x123b: "XFS_LI_EFD",
    0x123c: "XFS_LI_IUNLINK",
    0x123d: "XFS_LI_INODE",
    0x123e: "XFS_LI_BUF",
    0x123f: "XFS_LI_DQUOT",
    0x1240: "XFS_LI_QUOTAOFF",
    0x1241: "XFS_LI_ICREATE",
    0x1242: "XFS_LI_RUI",
    0x1243: "XFS_LI_RUD",
    0x1244: "XFS_LI_CUI",
    0x1245: "XFS_LI_CUD",
    0x1246: "XFS_LI_BUI",
    0x1247: "XFS_LI_BUD",
    0x1248: "XFS_LI_ATTRI",
    0x1249: "XFS_LI_ATTRD",
    0x124a: "XFS_LI_XMI",
    0x124b: "XFS_LI_XMD",
}


def fmt_lsn(lsn):
    lsn = int(lsn)
    if lsn == -1 or lsn == 0xffffffffffffffff:
        return "NULL(-1)"
    cyc = (lsn >> 32) & 0xffffffff
    blk = lsn & 0xffffffff
    return "{}:{}".format(cyc, blk)


def crack_grant(val):
    val = int(val)
    cyc = (val >> 32) & 0xffffffff
    byt = val & 0xffffffff
    return cyc, byt


def task_state_short(t):
    try:
        st = int(t.__state) if hasattr(t, "__state") else int(t.state)
        if st == 0:
            return "RU"
        if (st & 0x402) == 0x402:
            return "ID"
        if st & 2:
            return "UN"
        if st & 1:
            return "IN"
        if st & 4:
            return "ST"
        return hex(st)
    except Exception:
        return "?"


def waitq_tasks(wq_su):
    """Return list of (pid, comm, state_str) waiting on a wait_queue_head_t."""
    out = []
    try:
        if int(wq_su.head.next) == int(wq_su.head):
            return out
        for t in decode_waitq(wq_su):
            out.append((int(t.pid), str(t.comm), task_state_short(t)))
    except Exception:
        pass
    return out


def ticket_waiters(head_su):
    """Return list of (pid, comm, state_str, curr_res, unit_res) on xlog_grant_head.waiters."""
    out = []
    try:
        for tk in readSUListFromHead(int(head_su.waiters), "t_queue", "struct xlog_ticket", maxel=256, warn=False):
            t = tk.t_task
            pid = int(t.pid) if t else 0
            comm = str(t.comm) if t else "-"
            st = task_state_short(t) if t else "?"
            out.append((pid, comm, st, int(tk.t_curr_res), int(tk.t_unit_res)))
    except Exception:
        pass
    return out


def super_devname(sb):
    try:
        if sb.s_bdev and sb.s_bdev.bd_disk:
            return str(sb.s_bdev.bd_disk.disk_name)
    except Exception:
        pass
    try:
        return str(sb.s_id)
    except Exception:
        return "?"


def get_xfs_mounts():
    out = []
    seen_sb = set()
    for vfsmount, superblk, fstype, devname, mnt in getMount():
        if str(fstype) != "xfs":
            continue
        sb = readSU("struct super_block", superblk)
        if not sb.s_fs_info:
            continue
        sb_addr = int(sb)
        if sb_addr in seen_sb:
            continue
        seen_sb.add(sb_addr)
        mp = readSU("struct xfs_mount", int(sb.s_fs_info))
        out.append((str(mnt), str(devname), sb, mp))
    return out


def print_waiters(label, wlist):
    if not wlist:
        return
    print("  {}: ({} waiter(s))".format(label, len(wlist)))
    for pid, comm, st in wlist[:16]:
        print("    PID {:<7} {:<16} ({})".format(pid, comm, st))
    if len(wlist) > 16:
        print("    ... (+{} more)".format(len(wlist) - 16))


def print_interpretation(info):
    notes = []

    if info["frozen"]:
        notes.append(
            "FROZEN FILESYSTEM: s_writers.frozen={}; new writes/transactions are blocked until thawed.".format(
                info["frozen"]
            )
        )

    if info["resv_waiters"] or info["write_waiters"]:
        pids = [str(w[0]) for w in (info["resv_waiters"] + info["write_waiters"])[:6]]
        notes.append(
            "LOG GRANT EXHAUSTION: {} reserve and {} write grant waiter(s) (PIDs: {}); "
            "log space or tail progress is blocking new transactions.".format(
                len(info["resv_waiters"]), len(info["write_waiters"]), ", ".join(pids)
            )
        )

    if info["used_pct"] is not None and info["used_pct"] >= 75.0:
        notes.append(
            "HIGH LOG USAGE: {}/{} blocks ({:.1f}%) in use; AIL tail pushing (xfsaild) may be lagging.".format(
                info["used_blocks"], info["log_blocks"], info["used_pct"]
            )
        )

    if info["syncing_iclogs"] > 0 and info["iclog_waiters"]:
        notes.append(
            "ICLOG SYNC STALL: {} iclog(s) in SYNCING/WANT_SYNC with {} waiter(s) on ic_force_wait/ic_write_wait; "
            "check log device ({}) I/O with io_trace.py.".format(
                info["syncing_iclogs"], len(info["iclog_waiters"]), info["logdev"]
            )
        )
    elif info["iclog_waiters"]:
        notes.append(
            "ICLOG WAITERS: {} task(s) waiting on ic_force_wait/ic_write_wait.".format(
                len(info["iclog_waiters"])
            )
        )

    if info["cil_committing"] > 0 or info["cil_waiters"]:
        short_dev = info["dev"].split("/")[-1]
        notes.append(
            "CIL PUSH/COMMIT ACTIVITY: {} committing CIL context(s), {} CIL waiter(s); "
            "if stalled, inspect xfs-cil/{} kworkers with wq_stuck.py.".format(
                info["cil_committing"], len(info["cil_waiters"]), short_dev
            )
        )

    if info["ail_state"] == "UN":
        notes.append(
            "AIL PUSHER BLOCKED: xfsaild (PID {}) is in UN state (ail_log_flush={}); "
            "run 'bt {}' or lock_graph.py to see what is blocking metadata writeback.".format(
                info["ail_pid"], info["ail_log_flush"], info["ail_pid"]
            )
        )
    elif info["ail_count"] >= 1000:
        notes.append(
            "LARGE AIL BACKLOG: {}+ items in AIL pinning tail LSN {}; check xfsaild/metadata I/O.".format(
                info["ail_count"], info["tail_lsn"]
            )
        )

    if info["flush_waiters"] or info["ail_empty_waiters"]:
        notes.append(
            "FLUSH/AIL WAITERS: {} on l_flush_wait, {} on ail_empty.".format(
                len(info["flush_waiters"]), len(info["ail_empty_waiters"])
            )
        )

    if not notes:
        notes.append("HEALTHY/IDLE: No grant waiters, iclog sync stalls, CIL waiters, or blocked xfsaild.")

    print("  Interpretation:")
    for n in notes:
        print("    * {}".format(n))


def inspect_xfs_mount(mnt, dev, sb, mp, args):
    print("=== xfs mount={} dev={} <xfs_mount 0x{:x}> ===".format(mnt, dev, int(mp)))

    frozen = 0
    try:
        frozen = int(sb.s_writers.frozen)
    except Exception:
        pass

    opstate_s = "-"
    try:
        opstate_s = hex(int(mp.m_opstate))
    except Exception:
        try:
            opstate_s = hex(int(mp.m_flags))
        except Exception:
            pass

    logdev = dev
    try:
        if mp.m_logdev_targp and mp.m_logdev_targp.bt_bdev and mp.m_logdev_targp.bt_bdev.bd_disk:
            logdev = str(mp.m_logdev_targp.bt_bdev.bd_disk.disk_name)
    except Exception:
        pass

    print("  frozen={}  m_opstate={}  data_dev={}  log_dev={}".format(frozen, opstate_s, dev, logdev))

    log = mp.m_log
    if not log:
        print("  (no xlog attached)")
        return

    log_blocks = int(log.l_logBBsize)
    log_bytes = int(log.l_logsize)
    head_cyc = int(log.l_curr_cycle)
    head_blk = int(log.l_curr_block)
    tail_lsn = int(log.l_tail_lsn.counter)
    tail_cyc = (tail_lsn >> 32) & 0xffffffff
    tail_blk = tail_lsn & 0xffffffff

    used_blocks = None
    used_pct = None
    if log_blocks > 0:
        ub = (head_cyc - tail_cyc) * log_blocks + (head_blk - tail_blk)
        if 0 <= ub <= log_blocks:
            used_blocks = ub
            used_pct = (100.0 * ub) / log_blocks

    l_opstate = "-"
    try:
        l_opstate = hex(int(log.l_opstate))
    except Exception:
        pass

    usage_s = "{}/{} BB ({:.1f}%)".format(used_blocks, log_blocks, used_pct) if used_blocks is not None else "unknown"
    print("  xlog <0x{:x}>: size={}B ({} BB)  head={}:{}  tail={}:{}  used={}  l_opstate={}".format(
        int(log), log_bytes, log_blocks, head_cyc, head_blk, tail_cyc, tail_blk, usage_s, l_opstate
    ))

    resv_cyc, resv_byt = crack_grant(log.l_reserve_head.grant.counter)
    write_cyc, write_byt = crack_grant(log.l_write_head.grant.counter)
    resv_waiters = ticket_waiters(log.l_reserve_head)
    write_waiters = ticket_waiters(log.l_write_head)
    flush_waiters = waitq_tasks(log.l_flush_wait)

    print("  grant_heads: reserve={}:{}B (waiters={})  write={}:{}B (waiters={})  flush_waiters={}".format(
        resv_cyc, resv_byt, len(resv_waiters), write_cyc, write_byt, len(write_waiters), len(flush_waiters)
    ))
    for label, tw in (("l_reserve_head.waiters", resv_waiters), ("l_write_head.waiters", write_waiters)):
        if tw:
            print("  {}:".format(label))
            for pid, comm, st, cres, ures in tw[:16]:
                print("    PID {:<7} {:<16} ({}) curr_res={} unit_res={}".format(pid, comm, st, cres, ures))
    print_waiters("l_flush_wait", flush_waiters)

    # In-core logs (iclogs)
    iclog_head = log.l_iclog
    iclogs = []
    iclog_waiters = []
    syncing_iclogs = 0
    if iclog_head:
        cur = iclog_head
        seen_ic = set()
        for _ in range(max(int(log.l_iclog_bufs), 64)):
            addr = int(cur)
            if not addr or addr in seen_ic:
                break
            seen_ic.add(addr)
            st_num = int(cur.ic_state)
            st_name = XLOG_ICLOG_STATES.get(st_num, str(st_num))
            if st_num in (1, 2):  # WANT_SYNC, SYNCING
                syncing_iclogs += 1
            fw = waitq_tasks(cur.ic_force_wait)
            ww = waitq_tasks(cur.ic_write_wait)
            iclog_waiters.extend(fw)
            iclog_waiters.extend(ww)
            iclogs.append((addr, st_name, int(cur.ic_offset), int(cur.ic_size), int(cur.ic_refcnt.counter), fw, ww))
            cur = cur.ic_next
            if int(cur) == int(iclog_head):
                break

    ic_summary = Counter(ic[1] for ic in iclogs)
    ic_sum_s = ", ".join("{}:{}".format(k, v) for k, v in sorted(ic_summary.items())) if ic_summary else "-"
    print("  iclogs ({}): {}  force/write_waiters={}".format(len(iclogs), ic_sum_s, len(iclog_waiters)))
    if args.verbose or iclog_waiters or syncing_iclogs:
        for addr, st_name, off, sz, refcnt, fw, ww in iclogs:
            if args.verbose or st_name != "ACTIVE" or fw or ww:
                print("    iclog 0x{:x} state={} off={}/{} refcnt={} force_w={} write_w={}".format(
                    addr, st_name, off, sz, refcnt, len(fw), len(ww)
                ))
                print_waiters("ic_force_wait", fw)
                print_waiters("ic_write_wait", ww)

    # CIL
    cil = log.l_cilp
    cil_committing = 0
    cil_waiters = []
    if cil:
        cur_seq = int(cil.xc_current_sequence)
        push_seq = int(cil.xc_push_seq)
        ctx = cil.xc_ctx
        ctx_seq = int(ctx.sequence) if ctx else 0
        ctx_space = int(ctx.space_used.counter) if ctx else 0
        comm_list = readSUListFromHead(int(cil.xc_committing), "committing", "struct xfs_cil_ctx", maxel=256, warn=False)
        comm_list.sort(key=lambda c: int(c.sequence))
        cil_committing = len(comm_list)
        w_commit = waitq_tasks(cil.xc_commit_wait)
        w_start = waitq_tasks(cil.xc_start_wait)
        w_push = waitq_tasks(cil.xc_push_wait)
        cil_waiters = w_commit + w_start + w_push
        print("  CIL: cur_seq={}  push_seq={}  ctx_seq={} (space_used={}B)  committing={}  waiters(commit/start/push)={}/{}/{}".format(
            cur_seq, push_seq, ctx_seq, ctx_space, cil_committing, len(w_commit), len(w_start), len(w_push)
        ))
        if args.verbose and comm_list:
            for c in comm_list[:16]:
                print("    committing ctx 0x{:x}: seq={} start_lsn={} commit_lsn={} space_used={}B".format(
                    int(c), int(c.sequence), fmt_lsn(c.start_lsn), fmt_lsn(c.commit_lsn), int(c.space_used.counter)
                ))
        print_waiters("xc_commit_wait", w_commit)
        print_waiters("xc_start_wait", w_start)
        print_waiters("xc_push_wait", w_push)

    # AIL
    ail = mp.m_ail if mp.m_ail else log.l_ailp
    ail_pid = 0
    ail_state = "-"
    ail_log_flush = 0
    ail_count = 0
    ail_empty_waiters = []
    if ail:
        if ail.ail_task:
            ail_pid = int(ail.ail_task.pid)
            ail_state = task_state_short(ail.ail_task)
        ail_log_flush = int(ail.ail_log_flush)
        ail_empty_waiters = waitq_tasks(ail.ail_empty)
        ail_items = readSUListFromHead(int(ail.ail_head), "li_ail", "struct xfs_log_item", maxel=10000, warn=False)
        ail_count = len(ail_items)
        type_counts = Counter(XFS_LI_NAMES.get(int(li.li_type), hex(int(li.li_type))) for li in ail_items)
        oldest_lsn = fmt_lsn(ail_items[0].li_lsn) if ail_items else "-"
        print("  AIL: xfsaild PID={} ({})  head_lsn={}  target={}  last_pushed={}  log_flush={}  items={}{}  oldest_lsn={}".format(
            ail_pid, ail_state, fmt_lsn(ail.ail_head_lsn), fmt_lsn(ail.ail_target),
            fmt_lsn(ail.ail_last_pushed_lsn), ail_log_flush,
            ail_count, ("+" if ail_count >= 10000 else ""), oldest_lsn
        ))
        if type_counts:
            tc_s = ", ".join("{}:{}".format(k, v) for k, v in type_counts.most_common())
            print("  AIL item types: {}".format(tc_s))
        if args.verbose and ail_items:
            for li in ail_items[:20]:
                tname = XFS_LI_NAMES.get(int(li.li_type), hex(int(li.li_type)))
                print("    li 0x{:x} type={} lsn={} flags={}".format(
                    int(li), tname, fmt_lsn(li.li_lsn), hex(int(li.li_flags))
                ))
            if len(ail_items) > 20:
                print("    ... (+{} more AIL items)".format(len(ail_items) - 20))
        print_waiters("ail_empty", ail_empty_waiters)

    if not args.raw:
        print_interpretation({
            "dev": dev,
            "logdev": logdev,
            "frozen": frozen,
            "resv_waiters": resv_waiters,
            "write_waiters": write_waiters,
            "flush_waiters": flush_waiters,
            "used_blocks": used_blocks,
            "log_blocks": log_blocks,
            "used_pct": used_pct,
            "syncing_iclogs": syncing_iclogs,
            "iclog_waiters": iclog_waiters,
            "cil_committing": cil_committing,
            "cil_waiters": cil_waiters,
            "ail_pid": ail_pid,
            "ail_state": ail_state,
            "ail_log_flush": ail_log_flush,
            "ail_count": ail_count,
            "ail_empty_waiters": ail_empty_waiters,
            "tail_lsn": "{}:{}".format(tail_cyc, tail_blk),
        })


def main():
    parser = argparse.ArgumentParser(
        prog="xfs_show",
        description="Inspect XFS mounts, xlog, iclogs, CIL, AIL, and hang conditions.",
    )
    parser.add_argument("-v", "--verbose", action="count", default=0, help="Show individual iclogs, CIL contexts, and AIL items")
    parser.add_argument("-m", "--mount", help="Filter by mountpoint or device substring")
    parser.add_argument("--raw", action="store_true", help="Omit human-readable interpretation")
    parser.add_argument("--version", action="store_true", help="Show version and exit")
    args = parser.parse_args()

    if args.version:
        print(VERSION)
        return

    mounts = get_xfs_mounts()
    if not mounts:
        print("No mounted XFS filesystems found.")
        return

    for mnt, dev, sb, mp in mounts:
        if args.mount and args.mount not in mnt and args.mount not in dev:
            continue
        inspect_xfs_mount(mnt, dev, sb, mp, args)


if __name__ == "__main__":
    main()
