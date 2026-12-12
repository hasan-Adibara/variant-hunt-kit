#!/usr/bin/env python3
"""
nfs41-proto-fuzz.py -- lab fuzzer for the NFSv4.1 session slot-table
state machine (fs/nfsd nfs4state.c).

Targets the candidate map from REPORT-campaign1-nfsd.md:
  Phase A: DRC slot growth trigger (slotid == maxreqs-1, cachethis)
  Phase B: grow/destroy/recreate races over multiple sockets
  Phase C: replay-vs-accept interleavings on one slot

LAB ONLY. Run against a KASAN nfsd VM you own (see lab/vm-setup.md).
Pure stdlib. Phases B/C want --threads > 1.

Usage:
  python3 nfs41-proto-fuzz.py 192.168.122.50 2049 --minutes 60 --threads 4
"""
import argparse, random, socket, struct, sys, threading, time

# ---- XDR helpers -----------------------------------------------------------

def u32(v): return struct.pack(">I", v & 0xFFFFFFFF)
def u64(v): return struct.pack(">Q", v)
def opaque(b):
    if isinstance(b, str): b = b.encode()
    return u32(len(b)) + b + b"\x00" * ((4 - len(b) % 4) % 4)
def raw_opaque(b):  # no length prefix
    return b + b"\x00" * ((4 - len(b) % 4) % 4)

# NFSv4.1 opcodes we need
OP_SEQUENCE        = 53
OP_EXCHANGE_ID     = 42
OP_CREATE_SESSION  = 43
OP_DESTROY_SESSION = 44
OP_PUTROOTFH       = 24
OP_GETFH           = 10

NFS4_VERIFIER_SIZE = 8
SESSIONID_LEN      = 16

ERR_NAMES = {
    0: "NFS4_OK", 5: "NFS4ERR_DELAY", 6: "NFS4ERR_PERM", 2: "NFS4ERR_NOENT",
    8: "NFS4ERR_EXIST", 13: "NFS4ERR_ACCESS", 10003: "NFS4ERR_NOTSUPP",
    10004: "NFS4ERR_TOOSMALL", 10008: "NFS4ERR_STALE_CLIENTID",
    10009: "NFS4ERR_STALE_STATEID", 10016: "NFS4ERR_BADSESSION",
    10017: "NFS4ERR_BADSLOT", 10018: "NFS4ERR_COMPLETE_ALREADY",
    10019: "NFS4ERR_BADSLOT", 10020: "NFS4ERR_BAD_HIGH_SLOT",
    10021: "NFS4ERR_CONN_NOT_BOUND_TO_SESSION", 10023: "NFS4ERR_SEQ_FALSE_RETRY",
    10024: "NFS4ERR_BAD_SEQID", 10026: "NFS4ERR_SEQ_MISORDERED",
    10036: "NFS4ERR_REP_TOO_BIG_TO_CACHE", 10037: "NFS4ERR_RETRY_UNCACHED_REP",
    10039: "NFS4ERR_TOO_MANY_OPS", 10040: "NFS4ERR_TOO_MANY_RECS",
    10052: "NFS4ERR_BADXDR", 10058: "NFS4ERR_RESOURCE", 10063: "NFS4ERR_MAJOR",
    524: "RPC_GARBAGE / -EIO-class",
}

# ---- RPC layer -------------------------------------------------------------

class Rpc:
    def __init__(self, host, port, timeout=8):
        self.xid = random.randrange(0x10000000, 0x7F000000)
        self.s = socket.create_connection((host, port), timeout)
        self.s.settimeout(timeout)
    def call(self, prog, vers, proc, payload):
        self.xid += 1
        cred_body = u32(0) + opaque("fuzz-host") + u32(0) + u32(0) + u32(0)
        cred_len = u32(len(cred_body))
        # call: xid, msg_type=0, rpcvers=2, prog, vers, cred=AUTH_SYS none,
        # verf none, then proc args
        hdr = struct.pack(">IIIIIII", self.xid, 0, 2, prog, vers, proc,
                          1) + cred_len + cred_body + u32(0) + u32(0)  # AUTH_SYS cred, verf none
        pkt = hdr + payload
        rec = u32(0x80000000 | len(pkt)) + pkt  # record marking, last fragment
        self.s.sendall(rec)
        # read reply (single fragment is fine for nfsd replies we care about)
        try:
            rl = struct.unpack(">I", self._recv(4))[0]
        except socket.timeout:
            return None  # our own timeout is a triage signal, not a crash
        rl &= 0x7FFFFFFF
        buf = b""
        while len(buf) < rl:
            chunk = self._recv(min(65536, rl - len(buf)))
            if not chunk: return None
            buf += chunk
        return buf
    def _recv(self, n):
        got = self.s.recv(n)
        return got
    def close(self):
        try: self.s.close()
        except Exception: pass

def u32_at(b, off): return struct.unpack_from(">I", b, off)[0]

def parse_reply(r):
    """returns (xid_ok, accept_state, body_offset) or None"""
    if r is None or len(r) < 28: return None
    xid, mtype, reply_stat = struct.unpack_from(">III", r, 0)
    if mtype != 1 or reply_stat != 0: return None  # rejected / non-accepted
    # accepted reply: verf (flavor,len) + accept_state + then results
    off = 12
    flavor, = struct.unpack_from(">I", r, off); off += 4
    flen, = struct.unpack_from(">I", r, off); off += 4 + flen + ((4 - flen % 4) % 4)
    astate, = struct.unpack_from(">I", r, off); off += 4
    return (xid, astate, off)

# ---- COMPOUND builder ------------------------------------------------------

def op_sequence(sessionid, seqid, slotid, highest, cachethis):
    return u32(OP_SEQUENCE) + raw_opaque(sessionid) + u32(seqid) + u32(slotid) \
         + u32(highest) + u32(1 if cachethis else 0)

def op_exchange_id(client_owner):
    verifier = bytes(random.randrange(256) for _ in range(NFS4_VERIFIER_SIZE))
    return u32(OP_EXCHANGE_ID) + raw_opaque(verifier) + opaque(client_owner) \
         + u32(0) + u32(0) + u32(0)   # flags, spa_how=SP4_NONE, impl_id count=0

def channel_attrs(maxreqs, maxops=16):
    return u32(0) + u32(1048576) + u32(1048576) + u32(1048576) \
         + u32(maxops) + u32(maxreqs) + u32(0)   # rdma_ird count=0

def op_create_session(clientid, sequence, maxreqs):
    fore = channel_attrs(maxreqs)
    back = channel_attrs(1)
    sec_parms = u32(1) + u32(1) + u32(6) + b"Krbs\x00"  # keep it simple: AUTH_NONE-ish
    sec_parms = u32(1) + u32(0) + u32(0)  # 1 entry, flavor 0 (AUTH_NONE), opaque len 0
    return u32(OP_CREATE_SESSION) + u64(clientid) + u32(sequence) + u32(0) \
         + fore + back + u32(0) + sec_parms  # cb_program=0

def op_destroy_session(sessionid):
    return u32(OP_DESTROY_SESSION) + raw_opaque(sessionid)

def compound(minor, tag, ops):
    return opaque(tag) + u32(minor) + u32(len(ops)) + b"".join(ops)

def xdr_walk_uint32s(b, off, n):
    return [u32_at(b, off + 4*i) for i in range(n)]

# ---- Session driver --------------------------------------------------------

class Session:
    """Establishes a session, tracks slot table state, exposes SEQUENCE."""
    def __init__(self, host, port, maxreqs=16, log=print):
        self.host, self.port, self.log = host, port, log
        self.maxreqs = maxreqs
        self.clientid = None
        self.sessionid = None
        self.seqids = {}   # slotid -> next seqid
        self.tag_n = 0
        self.rpc = Rpc(host, port)
        self._establish()
    def _compound(self, ops):
        self.tag_n += 1
        payload = compound(1, "f%d" % self.tag_n, ops)
        return parse_reply(self.rpc.call(100003, 4, 1, payload))
    def _establish(self):
        owner = "vh-%08x" % random.randrange(1 << 32)
        r = self._compound([op_exchange_id(owner)])
        if not r or r[1] != 0: raise RuntimeError("EXCHANGE_ID failed: %r" % (r,))
        b = self.rpc_last; off = r[2]
        # skip compound status + tag echo is inside body; we walk crudely:
        # EXCHANGE_ID resok: clientid(8), seqid(4), flags(4), state_protect...
        # simplest robust path: scan for the 8-byte clientid heuristically is
        # unsafe, so we re-encode deterministically: nfsd returns eir_clientid
        # immediately after (status, ops-so-far). We implement a tiny cursor.
        off += 4  # compound status
        # tag
        tl = u32_at(b, off); off += 4 + tl + ((4 - tl % 4) % 4)
        off += 4  # ops count
        off += 4  # array count
        off += 4  # EXCHANGE_ID status
        self.clientid = struct.unpack_from(">Q", b, off)[0]
        # CREATE_SESSION
        r2 = self._compound([op_create_session(self.clientid, 1, self.maxreqs)])
        if not r2 or r2[1] != 0: raise RuntimeError("CREATE_SESSION failed: %r" % (r2,))
        b2 = self.rpc_last; off = r2[2] + 4
        tl = u32_at(b2, off); off += 4 + tl + ((4 - tl % 4) % 4)
        off += 4  # ops count
        off += 4  # array count
        off += 4  # CREATE_SESSION status
        self.sessionid = b2[off:off + SESSIONID_LEN]
        for s in range(self.maxreqs): self.seqids[s] = 2
        self.log("[+] session %s maxreqs=%d" % (self.sessionid.hex(), self.maxreqs))
    def sequence(self, slotid, cachethis=True, seqid=None, sessionid=None,
                 highest=None, opcount=2):
        sid = sessionid if sessionid is not None else self.sessionid
        if seqid is None:
            seqid = self.seqids.get(slotid, 1)
            self.seqids[slotid] = seqid + 1
        if highest is None: highest = slotid
        ops = [op_sequence(sid, seqid, slotid, highest, cachethis),
               u32(OP_PUTROOTFH)]
        r = self._compound(ops[:opcount])
        return r
    def destroy(self):
        if self.sessionid:
            self._compound([op_destroy_session(self.sessionid)])
            self.sessionid = None
    def close(self): self.rpc.close()

# fix: stash last raw reply for parsing
_orig_call = Rpc.call
def _call_keep(self, prog, vers, proc, payload):
    r = _orig_call(self, prog, vers, proc, payload)
    self.last_raw = r
    return r
Rpc.call = _call_keep
def parse_reply_keep(r):
    v = parse_reply(r)
    if v: v = v + (r,)
    return v
# monkey-Session compound to keep raw
def _compound_keep(self, ops):
    self.tag_n += 1
    payload = compound(1, "f%d" % self.tag_n, ops)
    raw = self.rpc.call(100003, 4, 1, payload)
    self.rpc_last = raw
    pr = parse_reply(raw)
    return pr
Session._compound = _compound_keep

# ---- Phases ----------------------------------------------------------------

STATS = {"grew": 0, "errs": {}, "odd": []}
def note_err(code):
    name = ERR_NAMES.get(code, "0x%x" % code)
    STATS["errs"][name] = STATS["errs"].get(name, 0) + 1

def read_slot_bounds(sess, r):
    """Try to detect a grown table: nfsd caps reply slot values; we infer
    growth from NFS4ERR_BADSLOT disappearing for higher slotids."""
    pass

def phase_a(host, port, minutes, log):
    """Growth trigger: use maxreqs-1 with cachethis, then probe beyond."""
    s = Session(host, port, maxreqs=16)
    end = time.time() + minutes * 60
    probe = 16
    while time.time() < end:
        r = s.sequence(15, cachethis=True)          # triggers growth heuristic
        if r is None: STATS["odd"].append("phase_a timeout on slot15")
        r = s.sequence(random.randrange(0, probe), cachethis=(random.random() < .5))
        if r:
            # probe one past current known maxreqs to detect growth
            probe = min(probe + (1 if random.random() < .3 else 0), 2048)
            if r[1] != 0: note_err(r[1])
    s.destroy(); s.close()

def phase_b(host, port, minutes, log):
    """Race: many sockets, grow + destroy + recreate interleaved."""
    end = time.time() + minutes * 60
    def worker(n):
        while time.time() < end:
            try:
                s = Session(host, port, maxreqs=random.choice([2, 8, 16, 32]))
                for i in range(random.randrange(5, 40)):
                    slot = random.randrange(0, s.maxreqs)
                    r = s.sequence(slot, cachethis=(random.random() < .4))
                    if r and r[1] != 0: note_err(r[1])
                    if random.random() < .15:
                        s.destroy()
                        s._establish()
                s.close()
            except Exception as e:
                log("[phase_b worker %d] %s" % (n, e))
                time.sleep(0.2)
    ts = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(4)]
    [t.start() for t in ts]
    [t.join() for t in ts]

def phase_c(host, port, minutes, log):
    """Replay-vs-accept on one slot: seq_false_retry / seq_misordered churn."""
    s = Session(host, port, maxreqs=4)
    end = time.time() + minutes * 60
    slot = 1
    base = 100
    while time.time() < end:
        seqid = base + random.randrange(0, 3)
        r = s.sequence(slot, cachethis=True, seqid=seqid)
        if r and r[1] != 0: note_err(r[1])
        if random.random() < .2:  # interleave a grow trigger on slot 3
            r = s.sequence(3, cachethis=True, seqid=1000 + random.randrange(50))
            if r and r[1] != 0: note_err(r[1])
    s.destroy(); s.close()

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("host"); ap.add_argument("port", type=int)
    ap.add_argument("--minutes", type=int, default=30)
    ap.add_argument("--phase", default="abc", help="any of a,b,c")
    args = ap.parse_args()
    log = print
    log("[*] lab fuzzer -> %s:%d for %d min (phases: %s)"
        % (args.host, args.port, args.minutes, args.phase))
    try:
        if "a" in args.phase: phase_a(args.host, args.port, args.minutes, log)
        if "b" in args.phase: phase_b(args.host, args.port, args.minutes, log)
        if "c" in args.phase: phase_c(args.host, args.port, args.minutes, log)
    except KeyboardInterrupt:
        pass
    log("\n[*] stats: %d distinct error classes" % len(STATS["errs"]))
    for k, v in sorted(STATS["errs"].items(), key=lambda x: -x[1]):
        log("    %-40s %d" % (k, v))
    for o in STATS["odd"][:20]: log("    ODD: %s" % o)
    log("[*] KASAN reports? check dmesg on the VM. Triage via checklist Q1-Q7.")

if __name__ == "__main__":
    main()
