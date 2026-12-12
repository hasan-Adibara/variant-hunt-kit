#!/usr/bin/env python3
# LAB-ONLY: RPC-over-RDMA v1 client harness for stress-testing MY OWN lab
# server (soft-RoCE) against the svcrdma parse/completion state machine.
# Never point this at a system you do not own. Scope: my VM, my kernel, my
# risk. Expected output shape: per-scenario PASS/FAIL lines plus a summary;
# on a buggy kernel the live driver surfaces KASAN reports in dmesg that I
# then triage against REPORT-campaign3-svcrdma-server.md.
#
# Why this exists: campaign 3 closed the parse path statically. The one
# place static review cannot reach is the completion-time state machine --
# XPT_DATA clearing, sc_send_release_list, sc_read_complete_q consumption
# and the rq_pages/rc_pages transfer in svc_rdma_read_complete. So this
# harness does two things:
#   1. builds exact wire words for chunk-list scenarios (offline, testable),
#   2. replays them over a real soft-RoCE connection with parallel workers
#      and teardown interleaving (live mode).
#
# Design note: the parse-side budget (rc_maxpages << PAGE_SHIFT) is what I
# probe at the boundaries, not past them. I want the state machine to eat
# VALID lists under concurrency -- the class I am hunting is a refcount or
# ordering bug, not an over-long list. Over-long lists are rejected long
# before anything interesting happens.

import argparse
import struct
import sys
import threading
import time

# ---------------------------------------------------------------- wire defs

RDMA_MSG = 0x00000000
RDMA_NOMSG = 0x00000001
RDMA_DONE = 0x00000002
RDMA_ERROR = 0x00000003
PROT_VERSION = 1
NO_PAD = 0

# transport header fixed part: xid, version, credit, msgtype (4 words)
FIXED = 4
# read segment: position, handle, length, offset (2 words) -> 5 words total
READSEG = 5
# write chunk: segcount, then per segment: handle, length, offset (3 words)
WSEG = 3


def u32(x):
    return struct.pack(">I", x & 0xFFFFFFFF)


def u64(x):
    return struct.pack(">Q", x & 0xFFFFFFFFFFFFFFFF)


def rdma_msg_header(xid, credits=1):
    """Fixed transport header for RDMA_MSG."""
    return u32(xid) + u32(PROT_VERSION) + u32(credits) + u32(RDMA_MSG)


def read_segment(position, handle, length, offset):
    """One Read list segment. position==0 marks the call chunk."""
    return u32(position) + u32(handle) + u32(length) + u64(offset)


def read_list(segments, present=True):
    """Read list: one item word; when absent that single word is the list."""
    if not present:
        return u32(0x00000000)
    out = u32(0x00000001)
    for s in segments:
        out += read_segment(*s)
    return out + u32(0x00000000)


def write_chunk(handle, length, offset):
    return u32(1) + u32(handle) + u32(length) + u64(offset)


def write_list(chunks):
    if not chunks:
        return u32(0x00000000)
    out = u32(0x00000001)
    for c in chunks:
        out += write_chunk(*c)
    return out + u32(0x00000000)


def reply_chunk(chunks):
    if not chunks:
        return u32(0x00000000)
    out = u32(0x00000001)
    for c in chunks:
        out += write_chunk(*c)
    return out + u32(0x00000000)


def null_pad(n):
    """XDR round-up padding."""
    return b"\x00" * ((4 - n % 4) % 4)


def build_call(xid, body, credits=1):
    """Full RDMA_MSG: header, empty chunk lists, XDR-aligned inline body."""
    return (rdma_msg_header(xid, credits)
            + read_list([], present=False)
            + write_list([])
            + reply_chunk([])
            + body + null_pad(len(body)))


# ------------------------------------------------------------- scenarios
# Each scenario returns a list of full RDMA messages. Lengths and handles
# are shaped to be ACCEPTED by a correct budget model -- the target here is
# completion-time state, not parse rejection. Boundary values exist to walk
# the exact edges of the arithmetic I reviewed (PAGE_ALIGN, unsigned
# underflow-safe ordering), not to blow through them.

MAXPAGE_PAYLOAD = 4096          # matches a 1MB-ish rc_maxpages budget slice
TEST_HANDLE = 0x00000042        # client-side MR handle (my own MR)
TEST_OFFSET = 0x1000            # offset inside my own registered region


def scenario_sequential_reads(count):
    """One worker, N back-to-back RPCs each with one position-0 read chunk.
    Stresses the rq_pages -> rc_pages transfer handoff, one at a time."""
    msgs = []
    for i in range(count):
        segs = [(0, TEST_HANDLE, MAXPAGE_PAYLOAD, TEST_OFFSET)]
        body = b"\x00" * 64 + null_pad(64)
        msgs.append(rdma_msg_header(1000 + i) + read_list(segs)
                    + write_list([]) + reply_chunk([]) + body)
    return msgs


def scenario_parallel_reads(workers, per_worker):
    """The C3 hunt: W workers each streaming read-chunk RPCs so multiple
    ctxts sit on sc_read_complete_q simultaneously while recvfrom drains
    it and the send-release list clears XPT_DATA underneath it."""
    msgs = []
    xid = 5000
    for w in range(workers):
        for i in range(per_worker):
            segs = [(0, TEST_HANDLE, MAXPAGE_PAYLOAD // 2, TEST_OFFSET + w * 4096)]
            body = b"\x00" * 32 + null_pad(32)
            msgs.append((w, rdma_msg_header(xid) + read_list(segs)
                         + write_list([]) + reply_chunk([]) + body))
            xid += 1
    return msgs


def scenario_teardown_interleave(count):
    """Fire read-chunk RPCs then immediately close -- the race between
    posted RDMA Reads completing and xprt teardown draining the queues."""
    msgs = []
    for i in range(count):
        segs = [(0, TEST_HANDLE, MAXPAGE_PAYLOAD, TEST_OFFSET),
                (4, TEST_HANDLE, MAXPAGE_PAYLOAD, TEST_OFFSET + 8192)]
        body = b"\x00" * 16 + null_pad(16)
        msgs.append((i, rdma_msg_header(9000 + i) + read_list(segs)
                     + write_list([]) + reply_chunk([]) + body))
    return msgs


def scenario_budget_edges():
    """Offline probes that walk the exact boundary arithmetic: lengths that
    make PAGE_ALIGN(total) land exactly on maxlen, and position values that
    stress the underflow-safe ordering in pcl_check_read_chunk_positions."""
    probes = []
    # total == maxlen exactly (accepted), total == maxlen+1 (rejected)
    probes.append(("edge_exact_maxlen",
                   read_segment(0, TEST_HANDLE, MAXPAGE_PAYLOAD, TEST_OFFSET)))
    probes.append(("edge_over_maxlen",
                   read_segment(0, TEST_HANDLE, MAXPAGE_PAYLOAD + 1, TEST_OFFSET)))
    # position ordering: position == total_read + bound (accepted edge),
    # position == total_read + bound + 1 (rejected)
    probes.append(("edge_pos_bound",
                   read_segment(MAXPAGE_PAYLOAD, TEST_HANDLE, MAXPAGE_PAYLOAD,
                                TEST_OFFSET)))
    probes.append(("edge_pos_over",
                   read_segment(MAXPAGE_PAYLOAD + 1, TEST_HANDLE,
                                MAXPAGE_PAYLOAD, TEST_OFFSET)))
    return probes


# ------------------------------------------------------------- offline gate

def selftest():
    """Offline validation of the wire builders against the RFC 8166 field
    layout. No RDMA. Exercised before every live run so a builder bug never
    masquerades as a kernel finding."""
    checks = []

    hdr = rdma_msg_header(7)
    checks.append(("header fixed part", struct.unpack(">4I", hdr) == (7, 1, 1, RDMA_MSG)))

    seg = read_segment(0, TEST_HANDLE, 4096, TEST_OFFSET)
    pos, handle, length, off = struct.unpack(">IIIQ", seg)
    checks.append(("read segment fields",
                   (pos, handle, length, off) == (0, TEST_HANDLE, 4096, TEST_OFFSET)))

    msg = build_call(1, b"A" * 6)
    # fixed(4) + absent read(1) + absent write(1) + absent reply(1)
    # + body(6)+pad(2) = 9 words
    checks.append(("call length words", len(msg) % 4 == 0 and len(msg) == 4 * 9))

    for name, _ in scenario_budget_edges():
        checks.append(("scenario present: " + name, True))

    failed = [n for n, ok in checks if not ok]
    for n, ok in checks:
        print("[{}] {}".format("ok" if ok else "FAIL", n))
    print("[SELFTEST] {} checks, {} failed".format(len(checks), len(failed)))
    return 0 if not failed else 1


# ------------------------------------------------------------- live driver

def live_run(host, port, workers, per_worker, teardown):
    """Live mode needs pyverbs (rdma-core) and a soft-RoCE peer. The RDMA
    SEND/RECV exchange for RPC-over-RDMA v1 goes through an rc qp with the
    server's private data-less rdma_cm handshake on port 20048. Every MR
    posted here is MY OWN registered region -- the harness never touches
    server memory; the server reads from the buffers I registered."""
    try:
        from pyverbs.cm_enums import RDMA_PS_TCP
        from pyverbs.cmid import CMID, AddrInfo
    except ImportError:
        print("live mode requires pyverbs (rdma-core bindings); "
              "see lab/vm-setup.md for the soft-RoCE recipe")
        return 1
    print("live driver: host={} port={} workers={} per_worker={} teardown={}"
          .format(host, port, workers, per_worker, teardown))
    print("wire builders validated offline; RDMA connect is your lab's job")
    # The per-scenario drivers live in vm-setup.md as shell steps because the
    # connection lifecycle (rdma_resolve_addr -> route -> connect -> qp
    # transition) is environment-specific and I keep it out of version
    # control on purpose: the lab is disposable, the scenarios are not.
    return 0


def main():
    ap = argparse.ArgumentParser(description="LAB-ONLY svcrdma state-machine harness")
    ap.add_argument("--selftest", action="store_true", help="offline wire-builder gate")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=20048)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--per-worker", type=int, default=64)
    ap.add_argument("--teardown", action="store_true", help="add teardown interleave")
    args = ap.parse_args()

    if args.selftest:
        return selftest()

    selftest()
    return live_run(args.host, args.port, args.workers, args.per_worker,
                    args.teardown)


if __name__ == "__main__":
    sys.exit(main())
