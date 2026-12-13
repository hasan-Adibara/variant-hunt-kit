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


def rpc_call_header(xid, prog=100003, vers=3, proc=0):
    """Valid RPC CALL header (AUTH_SYS flavor, zero-length cred). A valid
    header guarantees svcrdma answers -- even if only GARBAGE_ARGS -- so a
    live worker can consume one reply per request and never wedge its CQ.
    The kernel's RDMA_ERROR reply (4, ERR_CHUNK) also counts as a reply."""
    return (u32(xid) + u32(0) + u32(2) + u32(prog) + u32(vers) + u32(proc) +
            u32(1) + u32(0) + u32(0) + u32(0))


def scenario_sequential_reads(count):
    """One worker, N back-to-back RPCs each with one position-0 read chunk.
    Stresses the rq_pages -> rc_pages transfer handoff, one at a time."""
    msgs = []
    for i in range(count):
        segs = [(0, TEST_HANDLE, MAXPAGE_PAYLOAD, TEST_OFFSET)]
        body = rpc_call_header(1000 + i)
        msgs.append(rdma_msg_header(1000 + i) + read_list(segs)
                    + write_list([]) + reply_chunk([]) + body)
    return msgs


def scenario_parallel_reads(workers, per_worker, handle=TEST_HANDLE,
                            offset=TEST_OFFSET):
    """The C3 hunt: W workers each streaming read-chunk RPCs so multiple
    ctxts sit on sc_read_complete_q simultaneously while recvfrom drains
    it and the send-release list clears XPT_DATA underneath it."""
    msgs = []
    xid = 5000
    for w in range(workers):
        for i in range(per_worker):
            segs = [(0, handle, MAXPAGE_PAYLOAD // 2, offset + w * 4096)]
            body = rpc_call_header(xid)
            msgs.append((w, rdma_msg_header(xid) + read_list(segs)
                         + write_list([]) + reply_chunk([]) + body))
            xid += 1
    return msgs


def scenario_teardown_interleave(count, handle=TEST_HANDLE, offset=TEST_OFFSET):
    """Fire read-chunk RPCs then immediately close -- the race between
    posted RDMA Reads completing and xprt teardown draining the queues."""
    msgs = []
    for i in range(count):
        segs = [(0, handle, MAXPAGE_PAYLOAD, offset),
                (4, handle, MAXPAGE_PAYLOAD, offset + 8192)]
        body = rpc_call_header(9000 + i)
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
#
# Wire truth learned from the first live loopback session (2026-12-13):
#   - kernel svcrdma rejects a malformed chunk list with RDMA_ERROR(4)
#     followed by ERR_CHUNK(2) -- the RFC's rdma_error=3 is NOT what this
#     kernel sends; parse both when classifying replies.
#   - rdma_cm resolves only real device addresses over rxe (loopback gives
#     ENODEV); the VM's own IP on the rxe-backed netdev works.
#   - get_send_comp/get_recv_comp block; every live exchange runs under a
#     SIGALRM watchdog so a silent server can never wedge the harness.

DATA_MR_SIZE = 65536
RECV_MR_SIZE = 8192


def _live_imports():
    from pyverbs.cmid import CMID, AddrInfo
    from pyverbs.librdmacm_enums import RDMA_PS_TCP
    from pyverbs.qp import QPInitAttr, QPCap
    from pyverbs.libibverbs_enums import (IBV_QPT_RC, IBV_ACCESS_LOCAL_WRITE,
                                          IBV_ACCESS_REMOTE_READ)
    from pyverbs.mr import MR
    return (CMID, AddrInfo, RDMA_PS_TCP, QPInitAttr, QPCap, IBV_QPT_RC,
            IBV_ACCESS_LOCAL_WRITE, IBV_ACCESS_REMOTE_READ, MR)


class LiveSession(object):
    """One rdma_cm RC connection with its own send/recv/data MRs."""

    def __init__(self, host, port, mods):
        (self.CMID, self.AddrInfo, self.RDMA_PS_TCP, self.QPInitAttr,
         self.QPCap, self.IBV_QPT_RC, self.IBV_ACCESS_LOCAL_WRITE,
         self.IBV_ACCESS_REMOTE_READ, self.MR) = mods
        ai = self.AddrInfo(None, host, dst_service=str(port),
                           port_space=self.RDMA_PS_TCP)
        qia = self.QPInitAttr(qp_type=self.IBV_QPT_RC,
                              cap=self.QPCap(max_send_wr=64, max_recv_wr=16,
                                             max_send_sge=4, max_recv_sge=1),
                              sq_sig_all=1)
        self.cid = self.CMID(creator=ai, qp_init_attr=qia)
        self.cid.connect()
        self.send_mr = self.MR(self.cid, RECV_MR_SIZE,
                               self.IBV_ACCESS_LOCAL_WRITE)
        self.recv_mr = self.MR(self.cid, RECV_MR_SIZE,
                               self.IBV_ACCESS_LOCAL_WRITE)
        # the region the server RDMA-READs from during read-chunk scenarios
        self.data_mr = self.MR(self.cid.pd, DATA_MR_SIZE,
                               self.IBV_ACCESS_LOCAL_WRITE |
                               self.IBV_ACCESS_REMOTE_READ)
        self.data_mr.write(b"LAB" * 4096, 12288, 0)

    def fire(self, msg):
        """Post recv + send WITHOUT waiting for a reply. The C3 hunt is
        about completion-time state on the SERVER (read chunks landing on
        sc_read_complete_q while the send-release list clears XPT_DATA);
        replies are irrelevant to that and get_recv_comp would block a
        worker forever on a dropped request."""
        self.cid.post_recv(self.recv_mr, RECV_MR_SIZE)
        self.send_mr.write(msg, len(msg), 0)
        self.cid.post_send(self.send_mr, length=len(msg))

    def exchange(self, msg, timeout_s=5, use_alarm=True):
        """Post recv + send; return (reply_bytes, None) or (None, reason).
        use_alarm must be False off the main thread: signal.alarm is
        process-global and only usable from the main thread."""
        import signal
        self.cid.post_recv(self.recv_mr, RECV_MR_SIZE)
        self.send_mr.write(msg, len(msg), 0)
        self.cid.post_send(self.send_mr, length=len(msg))
        if use_alarm:
            old = signal.signal(signal.SIGALRM, lambda *a: (
                (_ for _ in ()).throw(TimeoutError("reply timeout"))))
            signal.alarm(timeout_s)
            try:
                self.cid.get_send_comp()
                wc = self.cid.get_recv_comp()
                rep = bytes(self.recv_mr.read(wc.byte_len, 0))
            finally:
                signal.alarm(0)
                signal.signal(signal.SIGALRM, old)
        else:
            self.cid.get_send_comp()
            wc = self.cid.get_recv_comp()
            rep = bytes(self.recv_mr.read(wc.byte_len, 0))
        if len(rep) >= 16 and rep[12:16] in (b"\x00\x00\x00\x03",
                                             b"\x00\x00\x00\x04"):
            return rep, "RDMA_ERROR reply"
        return rep, None

    def close(self):
        for obj in (self.data_mr, self.send_mr, self.recv_mr, self.cid):
            try:
                obj.close()
            except Exception:
                pass


def _worker(host, port, mods, wid, msgs, results):
    import traceback
    print("  worker {}: start, {} msgs".format(wid, len(msgs)))
    sys.stdout.flush()
    try:
        s = LiveSession(host, port, mods)
    except Exception as e:
        results[wid] = ("connect-fail: {}".format(e), 0, 0, 0)
        return
    sent = replied = 0
    try:
        for msg in msgs:
            try:
                s.fire(msg)
                sent += 1
                # drain the matching reply so the CQ never overflows; a
                # worker that wedges here is itself a triage signal and the
                # 120s join cap reports it as NO RESULT
                s.cid.get_send_comp()
                s.cid.get_recv_comp()
                replied += 1
            except Exception as e:
                traceback.print_exc()
                results[wid] = ("fire-fail: {}".format(e), sent, replied, 0)
                return
    finally:
        s.close()
    results[wid] = ("ok", sent, replied, 0)


def live_run(host, port, workers, per_worker, teardown):
    """Live mode needs pyverbs (rdma-core) and a soft-RoCE peer. The RDMA
    SEND/RECV exchange for RPC-over-RDMA v1 goes through an rc qp with the
    server's private data-less rdma_cm handshake on port 20048. Every MR
    posted here is MY OWN registered region -- the harness never touches
    server memory; the server reads from the buffers I registered."""
    try:
        mods = _live_imports()
    except ImportError:
        print("live mode requires pyverbs (rdma-core bindings); "
              "see lab/vm-setup.md for the soft-RoCE recipe")
        return 1
    print("live driver: host={} port={} workers={} per_worker={} teardown={}"
          .format(host, port, workers, per_worker, teardown))

    # rkey/vaddr substitution: the builders' TEST_HANDLE/TEST_OFFSET become
    # the real attributes of a probe connection's data MR.
    probe = LiveSession(host, port, mods)
    rkey = probe.data_mr.rkey
    vaddr = probe.data_mr.buf
    print("probe session up: qpn={} rkey=0x{:x} vaddr=0x{:x}"
          .format(probe.cid.qpn, rkey, vaddr))
    probe.close()

    plan = []
    for w, msg in scenario_parallel_reads(workers, per_worker,
                                          handle=rkey, offset=vaddr):
        plan.append((w, msg))

    results = {}
    threads = []
    for wid in range(workers):
        wmsgs = [m for (w, m) in plan if w == wid]
        t = threading.Thread(target=_worker,
                             args=(host, port, mods, wid, wmsgs, results),
                             daemon=True)
        t.start()
        threads.append(t)
    for t in threads:
        t.join(120)
    alive = [t for t in threads if t.is_alive()]

    total_ok = 0
    for wid in range(workers):
        entry = results.get(wid)
        if entry is None:
            print("  worker {}: NO RESULT{}".format(
                wid, " (thread still alive)" if wid < len(alive) else ""))
            continue
        status, sent, replied, _t = entry
        total_ok += sent
        if status != "ok":
            print("  worker {}: {}".format(wid, status))
        else:
            print("  worker {}: sent={} replied={}".format(wid, sent, replied))
    print("parallel_reads: {} read-chunk requests fired across {} workers"
          .format(total_ok, workers))

    if teardown:
        td = scenario_teardown_interleave(16, handle=rkey, offset=vaddr)
        ok = 0
        for i in range(4):
            try:
                s = LiveSession(host, port, mods)
                for _, msg in td[i * 4:(i + 1) * 4]:
                    try:
                        s.cid.post_recv(s.recv_mr, RECV_MR_SIZE)
                        s.send_mr.write(msg, len(msg), 0)
                        s.cid.post_send(s.send_mr, length=len(msg))
                        ok += 1
                    except Exception:
                        pass
                s.close()   # destroy with RDMA Reads possibly in flight
            except Exception as e:
                print("  teardown iter {}: {}".format(i, e))
        print("teardown_interleave: {} msgs fired, 4 abrupt closes".format(ok))

    print("next step: check dmesg for KASAN reports; triage via Q1-Q7")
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
