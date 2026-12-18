"""Live packet capture: tcpdump -> pcap -> TCP reassembly -> MC framing.

Snoops the TCP connection between a Minecraft client and an MCHPRS/vanilla
server (default 127.0.0.1:25565), tracks the login/configuration state
machines, unwraps the play-state compression framing, and yields the
clientbound block-change packet frames (id-prefixed -- the same shape as
Flashback game_packet payloads) for the coverage pipeline.

Packet IDs and the login flow are PER-PROTOCOL (PROTOCOL_PROFILES below):
they MOVED between generations, and hardcoding one generation silently
bricked the other. Verified profiles:
  765 (MCHPRS_IO 1.20.4) -- crates/network/src/packets/{clientbound,
      serverbound,mod}.rs, cross-checked against a real Replay Mod capture
      of that server (AND-gate lever/torch flips decode exactly):
      cb login 0x00 disconnect / 0x02 login_finished / 0x03 compression;
      sb login 0x00 login_start / 0x03 login_acknowledged;
      cb config 0x02 finish_configuration -> play (0x02 is NOT a disconnect
      here -- a 772-oriented machine read it as one, marked the stream done
      at the config->play boundary, and ignored every play packet silently);
      play cb 0x07 block_entity_data / 0x09 block_update /
      0x47 section_blocks_update (fixed-long section header).
  772 (MCHPRS 1.21.8) -- mc_data/packets.json + crates/core/src/server.rs:
      cb login 0x00 disconnect / 0x02 login_finished / 0x03 compression;
      sb login 0x00 login_start / 0x03 login_acknowledged;
      cb config 0x03 finish_configuration -> play, 0x02 disconnect;
      play cb 0x06 block_entity_data / 0x08 block_update /
      0x4d section_blocks_update
Compression (verified in crates/network/src/packets/mod.rs write_compressed/
read_compressed): after the server's SetCompression, every packet in BOTH
directions is framed [VarInt packet_length][VarInt data_length][data];
data_length == 0 means data is the uncompressed payload, otherwise data is
the zlib-wrapped (flate2 ZlibEncoder) remainder of the packet and its
decompressed size equals data_length (packet_length = len(data_length varint)
+ len(compressed bytes)).

Limitations: IPv4/TCP only, offline-mode servers (no encryption -- MCHPRS
is offline-only), and the capture must start before the client connects
(a mid-connection start misses the login handshake). Works on macOS
(lo0/en0) and Linux; needs root for tcpdump.
"""
import os
import platform
import select
import shutil
import socket
import struct
import subprocess
import time
import zlib

from .flashback import read_varint

PCAP_MAGIC = 0xa1b2c3d4

DLT_NULL = 0     # BSD loopback: 4-byte address-family header
DLT_EN10MB = 1
DLT_RAW = 12     # raw IPv4

TCP_SYN = 0x02
TCP_FIN = 0x01

# pcap link-layer types tcp_segments understands, and the names used in
# diagnostics. Anything else (Linux cooked SLL/SLL2 from '-i any', pflog,
# ...) is reported loudly instead of silently dropping every packet --
# the macOS lo0 byte-order bug was one instance of that failure class.
SUPPORTED_LINKTYPES = frozenset((DLT_NULL, DLT_EN10MB, DLT_RAW))
LINKTYPE_NAMES = {
    DLT_NULL: "NULL/Loopback (BSD, macOS lo0)",
    DLT_EN10MB: "EN10MB (Ethernet)",
    DLT_RAW: "RAW (bare IPv4)",
    113: "Linux cooked (SLL)",
    276: "Linux cooked v2 (SLL2)",
}


def linktype_note(network):
    """Human-readable name for a pcap link-layer type."""
    if network is None:
        return "unknown (no packets yet)"
    return LINKTYPE_NAMES.get(network, f"unknown (linktype {network})")


def unsupported_linktype(network):
    """Warning text when tcpdump emits a linktype this parser cannot read,
    or None when the type is handled. Keeps 'zero packets captured' from
    ever being silent again on a new OS."""
    if network in SUPPORTED_LINKTYPES:
        return None
    hint = (" -- on Linux, capture a concrete interface (e.g. 'lo', 'eth0', "
            "'wlan0') instead of 'any'" if network in (113, 276) else "")
    return (f"tcpdump reports linktype {linktype_note(network)}, which this "
            f"parser does not handle -- no packets will ever decode{hint}")

# Per-protocol state-machine ids and block packet ids (clientbound
# play-state packets that carry block changes). Sources for each profile are
# in the module docstring. Unknown protocols fall back to DEFAULT_PROFILE
# with a loud warning instead of failing silently.
PROTOCOL_PROFILES = {
    765: {
        "name": "1.20.4",
        "cb_login_disconnect": 0x00,
        "cb_login_success": 0x02,
        "cb_login_compression": 0x03,
        "midjoin_max_pid": 0x05,
        "sb_login_ack": 0x03,
        "sb_config_ack": 0x02,
        "cb_config_finish": 0x02,
        # 765 configuration has no disconnect id (0x00 is a plugin message)
        "cb_config_disconnect": None,
        "block_ids": frozenset((0x07, 0x09, 0x47)),
    },
    772: {
        "name": "1.21.8",
        "cb_login_disconnect": 0x00,
        "cb_login_success": 0x02,
        "cb_login_compression": 0x03,
        "midjoin_max_pid": 0x05,
        "sb_login_ack": 0x03,
        "sb_config_ack": 0x03,
        "cb_config_finish": 0x03,
        "cb_config_disconnect": 0x02,
        "block_ids": frozenset((0x06, 0x08, 0x4d)),
    },
}

DEFAULT_PROFILE = PROTOCOL_PROFILES[772]


def profile_for(protocol):
    """(profile, verified) for a handshake protocol version."""
    profile = PROTOCOL_PROFILES.get(protocol)
    return (profile if profile is not None else DEFAULT_PROFILE,
            profile is not None)


def write_varint(v):
    """VarInt encoder (test/support helper; the reader lives in flashback)."""
    out = bytearray()
    u = v & 0xFFFFFFFF
    while True:
        b = u & 0x7F
        u >>= 7
        out.append(b | (0x80 if u else 0))
        if not u:
            return bytes(out)


class _NeedMore(Exception):
    """Framing hit the end of the available bytes: wait for more."""


class _Desync(Exception):
    """Framing is provably wrong (bad length, bad zlib, ...)."""


class PcapFramer:
    """Incremental pcap stream parser: feed(raw bytes) -> (ts, frame) records."""

    def __init__(self):
        self.buf = b""
        self.network = None
        self.endian = "<"

    def feed(self, data):
        self.buf += data
        while True:
            if self.network is None:
                if len(self.buf) < 24:
                    return
                magic = self.buf[:4]
                if magic == struct.pack("<I", PCAP_MAGIC):
                    self.endian = "<"
                elif magic == struct.pack(">I", PCAP_MAGIC):
                    self.endian = ">"
                else:
                    raise ValueError(
                        f"not a pcap stream (magic {magic.hex()})")
                (_, _, _, _, _, network) = struct.unpack(
                    self.endian + "HHiIIi", self.buf[4:24])
                self.network = network
                self.buf = self.buf[24:]
                continue
            if len(self.buf) < 16:
                return
            ts_sec, ts_usec, incl, _orig = struct.unpack(
                self.endian + "IIII", self.buf[:16])
            if incl > 256 * 1024 * 1024:
                raise ValueError(f"absurd pcap record length {incl}")
            if len(self.buf) < 16 + incl:
                return
            frame = self.buf[16:16 + incl]
            self.buf = self.buf[16 + incl:]
            yield ts_sec + ts_usec / 1e6, frame


def tcp_segments(network, frame):
    """One captured frame -> [(src_ip, sport, dst_ip, dport, seq, flags,
    payload)] for IPv4/TCP, else []."""
    if network == DLT_EN10MB:
        if len(frame) < 14:
            return []
        ethertype = struct.unpack(">H", frame[12:14])[0]
        off = 14
        while ethertype in (0x8100, 0x88a8):  # VLAN / QinQ
            if len(frame) < off + 4:
                return []
            ethertype = struct.unpack(">H", frame[off + 2:off + 4])[0]
            off += 4
        if ethertype != 0x0800:
            return []
        ip = frame[off:]
    elif network == DLT_NULL:
        if len(frame) < 4:
            return []
        # BSD loopback: the 4-byte PF_ family is in the CAPTURING machine's
        # native byte order -- on macOS (arm64/x86_64) that is LITTLE-endian,
        # so AF_INET arrives as 02 00 00 00, not 00 00 00 02. Accept either
        # order; the IPv4 header that follows is self-describing (version
        # nibble), so the family header's order does not affect parsing.
        (family_be,) = struct.unpack(">I", frame[:4])
        (family_le,) = struct.unpack("<I", frame[:4])
        if socket.AF_INET not in (family_be, family_le):
            return []
        ip = frame[4:]
    elif network == DLT_RAW:
        ip = frame
    else:
        return []
    if len(ip) < 20 or (ip[0] >> 4) != 4:
        return []
    ihl = (ip[0] & 0xF) * 4
    if ip[9] != 6:  # TCP only
        return []
    src = socket.inet_ntoa(ip[12:16])
    dst = socket.inet_ntoa(ip[16:20])
    tcp = ip[ihl:]
    if len(tcp) < 20:
        return []
    sport, dport, seq = struct.unpack(">HHI", tcp[:8])
    flags = tcp[13]
    doff = (tcp[12] >> 4) * 4
    if doff < 20:
        return []
    return [(src, sport, dst, dport, seq, flags, tcp[doff:])]


class DirectionStream:
    """Reassembles one TCP direction into an ordered byte stream.

    Handles SYN seq consumption, retransmissions (fully or partially
    overlapping segments are trimmed/dropped), out-of-order segments
    (buffered until the gap fills), and FIN."""

    MAX_PENDING = 4 * 1024 * 1024

    def __init__(self):
        self.next_seq = None
        self.data = bytearray()
        self.pending = {}  # seq -> bytes, out-of-order
        self.closed = False

    def feed(self, seq, flags, payload):
        if flags & TCP_FIN:
            self.closed = True
        if self.next_seq is None:
            # first segment: a SYN consumes one sequence number
            self.next_seq = seq + 1 if (flags & TCP_SYN) else seq
        if not payload:
            return
        if seq + len(payload) <= self.next_seq:
            return  # retransmission, fully covered
        if seq < self.next_seq:
            payload = payload[self.next_seq - seq:]  # partial overlap: trim
            if not payload:
                return
            seq = self.next_seq
        if seq == self.next_seq:
            self.data += payload
            self.next_seq += len(payload)
            while self.pending.get(self.next_seq):
                chunk = self.pending.pop(self.next_seq)
                self.data += chunk
                self.next_seq += len(chunk)
        else:
            if sum(len(v) for v in self.pending.values()) > self.MAX_PENDING:
                self.pending.clear()  # gap unfillable; stream is broken
            self.pending[seq] = payload


class MCParser:
    """Minecraft packet framing + state machine over one reassembled
    direction. Emits (kind, data) into .out: ("frame", payload) for
    clientbound play-state block packets, ("meta", str) for lifecycle
    events (protocol detected, compression on, play started, ...)."""

    def __init__(self, direction, stream, profile=None):
        self.direction = direction  # "cb" (server->client) or "sb"
        self.stream = stream
        self.out = []
        self.off = 0
        self.state = "handshake" if direction == "sb" else "login"
        self.compressed = False
        self.desynced = False
        self.protocol = None
        self.profile = (profile if profile is not None else DEFAULT_PROFILE)
        self.on_compress = None       # connection wiring: cb SetCompression
        self.on_login_ack = None      # connection wiring: sb ack -> cb config
        self.on_protocol = None       # connection wiring: handshake -> profile
        self._retried_uncompressed = False
        self._warned_midjoin = False

    # -- framing ---------------------------------------------------------
    def _read_packet(self, buf):
        """Returns (consumed, packet_id, frame) where frame is the
        id-prefixed payload (decode_packet's input shape)."""
        pos = 0
        try:
            plen, pos = read_varint(buf, pos)
        except ValueError:
            raise _NeedMore()
        if plen < 1 or plen > 8 * 1024 * 1024:
            raise _Desync(f"packet length {plen}")
        if len(buf) < pos + plen:
            raise _NeedMore()
        body = buf[pos:pos + plen]
        consumed = pos + plen
        if self.compressed:
            try:
                dlen, dpos = read_varint(body, 0)
            except ValueError:
                raise _Desync("short data length")
            if dlen < 0:
                raise _Desync(f"negative data length {dlen}")
            rest = body[dpos:]
            if dlen == 0:
                frame = rest
            else:
                # data_length is the DECOMPRESSED size; the compressed bytes
                # fill the rest of the packet (verified against MCHPRS
                # read_compressed, which decompresses everything remaining)
                try:
                    frame = zlib.decompress(rest)
                except zlib.error:
                    try:
                        frame = zlib.decompressobj(-15).decompress(rest)
                    except zlib.error:
                        raise _Desync("zlib failure")
                if len(frame) != dlen:
                    raise _Desync(
                        f"decompressed {len(frame)} != data length {dlen}")
        else:
            frame = body
        try:
            pid, ipos = read_varint(frame, 0)
        except ValueError:
            raise _Desync("no packet id")
        if ipos == 0:
            raise _Desync("empty packet id")
        return consumed, pid, frame, frame[ipos:]

    def pump(self):
        if self.desynced or self.state in ("done", "ignored"):
            return
        while True:
            buf = bytes(self.stream.data[self.off:])
            retried = False
            while True:
                try:
                    consumed, pid, frame, rest = self._read_packet(buf)
                    break
                except _NeedMore:
                    return
                except _Desync:
                    # serverbound fallback: a pre-SetCompression packet can
                    # arrive after we saw the clientbound flag (vanilla
                    # encryption ordering); retry once uncompressed
                    if (self.direction == "sb" and self.compressed
                            and not self._retried_uncompressed):
                        self._retried_uncompressed = True
                        self.compressed = False
                        retried = True
                        continue
                    self._give_up()
                    return
            if retried:
                self.compressed = True
            self.off += consumed
            self._handle(pid, frame, rest)
            if self.off > 256 * 1024:  # trim consumed prefix
                del self.stream.data[:self.off]
                self.off = 0
            if self.state in ("done", "ignored", "desync"):
                return

    def _give_up(self):
        if not self.desynced:
            self.desynced = True
            self.out.append(("meta",
                             f"{self.direction} stream desynced -- framing "
                             "does not match; later packets on this "
                             "connection are ignored"))

    # -- state machines ---------------------------------------------------
    def _handle(self, pid, frame, rest):
        if self.direction == "sb":
            self._handle_sb(pid, rest)
        else:
            self._handle_cb(pid, frame, rest)

    def _handle_sb(self, pid, rest):
        if self.state == "handshake":
            if pid != 0:
                self._give_up()
                return
            try:
                proto, addr, port, next_state = parse_handshake(rest)
            except (ValueError, struct.error):
                self._give_up()
                return
            self.protocol = proto
            if next_state == 2:
                self.state = "login"
                self.out.append(("meta",
                                 f"handshake: protocol {proto}, "
                                 f"{addr}:{port}, intent=login"))
            else:
                # status ping or another intent: no play traffic follows
                self.state = "ignored"
            if self.on_protocol:
                self.on_protocol(proto)
        elif self.state == "login":
            if pid == self.profile["sb_login_ack"]:
                self.state = "config"
                if self.on_login_ack:
                    self.on_login_ack()
        elif (self.state == "config"
              and pid == self.profile["sb_config_ack"]):
            self.state = "play"  # client finished configuration
        # play serverbound packets carry no coverage signal

    def _handle_cb(self, pid, frame, rest):
        prof = self.profile
        if self.state == "login":
            if pid == prof["cb_login_compression"]:
                # SetCompression: framing switches AFTER this
                self.compressed = True
                self.out.append(("meta", "compression enabled"))
                if self.on_compress:
                    self.on_compress()
            elif pid == prof["cb_login_success"]:
                self.out.append(("meta", "login finished"))
            elif pid == prof["cb_login_disconnect"]:
                self.out.append(("meta", "server disconnected during login"))
                self.state = "done"
            elif pid > prof["midjoin_max_pid"] and not self._warned_midjoin:
                # ids at/below midjoin_max_pid are the only login-state ids;
                # anything else here means the capture started
                # mid-connection: the login packets were missed, so this
                # stream never reaches play
                self._warned_midjoin = True
                self.out.append(("meta",
                                 f"packet id {pid:#x} seen while in login "
                                 "state -- the capture likely started "
                                 "after the client connected; restart "
                                 "'mycelium live' before connecting"))
        elif self.state == "config":
            if pid == prof["cb_config_finish"]:  # finish_configuration
                self.state = "play"
                self.out.append(("meta", "play state: scoring block updates"))
            elif (prof["cb_config_disconnect"] is not None
                  and pid == prof["cb_config_disconnect"]):
                self.state = "done"
        elif self.state == "play":
            if pid in prof["block_ids"]:
                # the id-prefixed frame is decode_packet's input shape
                self.out.append(("frame", frame))


def parse_handshake(buf):
    """Handshake body: VarInt protocol, String address, UShort port,
    VarInt next_state."""
    pos = 0
    proto, pos = read_varint(buf, pos)
    alen, pos = read_varint(buf, pos)
    if alen < 0 or len(buf) < pos + alen:
        raise ValueError("bad handshake address")
    addr = buf[pos:pos + alen].decode("utf-8", "replace")
    pos += alen
    if len(buf) < pos + 2:
        raise ValueError("bad handshake port")
    (port,) = struct.unpack(">H", buf[pos:pos + 2])
    pos += 2
    next_state, _ = read_varint(buf, pos)
    return proto, addr, port, next_state


class ConnectionParser:
    """One TCP connection to the target port: reassembles both directions,
    runs the Minecraft state machines, and collects clientbound play-state
    block-change frames (.frames) plus lifecycle events (.metas)."""

    def __init__(self, port):
        self.port = port
        self.server_side = None  # "dst" once the server endpoint is known
        self.cb = DirectionStream()
        self.sb = DirectionStream()
        self.frames = []
        self.metas = []
        self.cb_parser = MCParser("cb", self.cb)
        self.sb_parser = MCParser("sb", self.sb)
        # SetCompression switches framing in BOTH directions from the next
        # packet on (MCHPRS sets its own compressed flag when sending it)
        self.cb_parser.on_compress = (
            lambda: setattr(self.sb_parser, "compressed", True))
        self.sb_parser.on_login_ack = self._on_sb_ack
        self.sb_parser.on_protocol = self._apply_protocol

    def _on_sb_ack(self):
        # the client acks login only after receiving SetCompression +
        # login_finished; the server starts configuration on the ack, so
        # clientbound config packets can only follow
        if self.cb_parser.state == "login":
            self.cb_parser.state = "config"

    def _apply_protocol(self, proto):
        """The handshake revealed the client's protocol: switch both state
        machines to that protocol's verified id profile (ids moved between
        generations -- see PROTOCOL_PROFILES). The handshake always precedes
        any play traffic, so no packet is ever scored under the wrong
        profile."""
        profile, verified = profile_for(proto)
        self.sb_parser.profile = profile
        self.cb_parser.profile = profile
        if not verified:
            self.metas.append(
                f"WARNING: protocol {proto} has no verified packet-id "
                "profile (known: "
                + ", ".join(str(k) for k in sorted(PROTOCOL_PROFILES))
                + "); assuming the 1.21.x ids -- if play packets are not "
                "scored, this server's version needs a profile")

    def feed(self, src_ip, sport, dst_ip, dport, seq, flags, payload):
        """Returns False when neither endpoint is the target port."""
        if self.server_side is None:
            if dport == self.port:
                self.server_side = "dst"
            elif sport == self.port:
                self.server_side = "src"
            else:
                return False
        # each captured segment belongs to exactly one direction: the one
        # whose endpoint is NOT the server port carries client->server
        # traffic (serverbound), the other carries server->client
        if self.server_side == "dst":
            stream = self.sb if dport == self.port else self.cb
        else:
            stream = self.cb if sport == self.port else self.sb
        stream.feed(seq, flags, payload)
        self.sb_parser.pump()
        self.cb_parser.pump()
        self._drain()
        return True

    def _drain(self):
        for parser in (self.sb_parser, self.cb_parser):
            while parser.out:
                kind, data = parser.out.pop(0)
                if kind == "frame":
                    self.frames.append(data)
                else:
                    self.metas.append(data)


class TcpdumpSource:
    """tcpdump subprocess -> pcap -> connections -> events.

    events() yields:
      ("timeout",)              -- idle poll tick (deadline/flush checks)
      (elapsed, "meta", str)    -- lifecycle / protocol info
      (elapsed, "frame", bytes) -- clientbound block-change packet frame
    """

    POLL = 0.5
    MAX_CONNECTIONS = 64

    def __init__(self, port=25565, server="127.0.0.1", iface=None):
        self.port = port
        self.server = server
        self.iface = iface or (
            "lo0" if server in ("127.0.0.1", "localhost", "::1") else "en0")
        self.conns = {}
        self.proc = None
        # capture diagnostics: how much tcpdump actually emitted, and how
        # much of it survived IPv4/TCP parsing -- distinguishes "nothing on
        # this interface" from "traffic arrives but the parser drops it"
        self.stats = {"pcap_records": 0, "segments": 0, "linktype": None}
        self._linktype_warned = False

    def describe(self):
        return (f"tcp port {self.port} on {self.iface} "
                f"(server {self.server})")

    def start(self):
        if hasattr(os, "geteuid") and os.geteuid() != 0:
            raise RuntimeError(
                "packet capture needs root: re-run as "
                "'sudo python -m mycelium live ...'")
        tcpdump = "/usr/sbin/tcpdump"
        if not os.path.exists(tcpdump):
            tcpdump = "tcpdump"
        cmd = [tcpdump, "-n", "-tt", "-s", "0", "-U", "-i", self.iface,
               "-w", "-", f"tcp port {self.port}"]
        self.proc = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        time.sleep(0.25)  # fail fast on a bad interface / permissions
        if self.proc.poll() is not None:
            err = self.proc.stderr.read().decode("utf-8", "replace").strip()
            raise RuntimeError(f"tcpdump failed: {err or self.proc.returncode}")

    def close(self):
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.proc.kill()

    def events(self):
        if self.proc is None:
            self.start()
        framer = PcapFramer()
        t0 = None
        fd = self.proc.stdout.fileno()
        while True:
            r, _, _ = select.select([fd], [], [], self.POLL)
            if not r:
                if self.proc.poll() is not None:
                    break
                yield ("timeout",)
                continue
            try:
                chunk = os.read(fd, 65536)
            except OSError:
                break
            if not chunk:
                break
            try:
                records = list(framer.feed(chunk))
            except ValueError as exc:
                err = self.proc.stderr.read().decode("utf-8", "replace")
                raise RuntimeError(f"{exc} (tcpdump: {err.strip()})")
            if framer.network is not None and not self._linktype_warned:
                msg = unsupported_linktype(framer.network)
                if msg:
                    self._linktype_warned = True
                    yield (0.0, "meta", f"WARNING: {msg}")
            for ts, frame in records:
                if t0 is None:
                    t0 = ts
                self.stats["pcap_records"] += 1
                self.stats["linktype"] = framer.network
                for seg in tcp_segments(framer.network, frame):
                    self.stats["segments"] += 1
                    yield from self._feed_segment(ts - t0, *seg)
        rc = self.proc.poll()
        if rc not in (0, None):
            err = self.proc.stderr.read().decode("utf-8", "replace")
            raise RuntimeError(f"tcpdump exited ({rc}): {err.strip()}")

    def _feed_segment(self, elapsed, src_ip, sport, dst_ip, dport,
                      seq, flags, payload):
        # Both directions of one TCP connection must share ONE
        # ConnectionParser: the client->server and server->client segments
        # carry swapped endpoints, so a raw 5-tuple key would split them
        # into two parsers -- the cb parser would never see the client's
        # login_acknowledged and could never leave the login state. Key by
        # the sorted endpoint pair instead; ConnectionParser.feed routes
        # each segment to the right direction by port.
        key = tuple(sorted(((src_ip, sport), (dst_ip, dport))))
        conn = self.conns.get(key)
        if conn is None:
            if len(self.conns) >= self.MAX_CONNECTIONS:
                self.conns.pop(next(iter(self.conns)))
            conn = self.conns[key] = ConnectionParser(self.port)
        if not conn.feed(src_ip, sport, dst_ip, dport, seq, flags, payload):
            self.conns.pop(key, None)
            return
        while conn.metas:
            yield (elapsed, "meta", conn.metas.pop(0))
        while conn.frames:
            yield (elapsed, "frame", conn.frames.pop(0))


def doctor(server="127.0.0.1", port=25565, iface=None, timeout=4.0,
           status=print):
    """One-command diagnosis of the live-capture stack on this machine.

    Walks every layer that can silently fail -- OS/arch, privileges, the
    tcpdump binary, the capture interface, and the full
    tcpdump -> pcap -> IPv4/TCP parse chain (exercised with a real probe
    connection to the target port) -- and prints a paste-able verdict.
    Returns True when the capture chain is healthy. This is the tool to
    hand someone debugging 'live sees nothing' on an unfamiliar OS."""
    def say(line):
        status(line)

    say("[mycelium doctor] live-capture self-test")
    say(f"  platform:    {platform.system()} {platform.release()} "
        f"({platform.machine()}), Python {platform.python_version()}")
    if platform.system() == "Windows":
        say("  verdict:     FAIL -- live capture is not supported on Windows "
            "yet (it drives tcpdump; Npcap/dumpcap support is not "
            "implemented). Options: run the server+capture under WSL2, or "
            "send Flashback replay zips and use 'mycelium report' (pure "
            "Python, works on any OS).")
        return False

    if hasattr(os, "geteuid"):
        if os.geteuid() == 0:
            say("  privileges:  root OK")
        else:
            say("  privileges:  FAIL -- not root; packet capture needs root "
                "(re-run with sudo)")

    tcpdump = "/usr/sbin/tcpdump"
    if not os.path.exists(tcpdump):
        tcpdump = shutil.which("tcpdump")
    if tcpdump is None:
        say("  tcpdump:     FAIL -- not found (macOS: /usr/sbin/tcpdump; "
            "Linux: install the tcpdump package)")
        say("  verdict:     FAIL -- no tcpdump, live capture cannot start")
        return False
    try:
        ver = subprocess.run([tcpdump, "--version"], capture_output=True,
                             timeout=5)
        say(f"  tcpdump:     {tcpdump} -- "
            f"{ver.stdout.decode().splitlines()[0].strip()}")
    except (OSError, subprocess.SubprocessError, IndexError) as exc:
        say(f"  tcpdump:     FAIL -- cannot run: {exc}")
        return False

    source = TcpdumpSource(port=port, server=server, iface=iface)
    say(f"  target:      {source.describe()}")
    try:
        probe = socket.create_connection((server, port), timeout=2)
        probe.close()
        say(f"  server:      {server}:{port} reachable (TCP connect OK)")
    except OSError as exc:
        say(f"  server:      {server}:{port} not reachable ({exc}) -- the "
            "capture probe still exercises the chain (SYN/RST traffic)")

    try:
        source.start()
    except RuntimeError as exc:
        say(f"  capture:     FAIL -- {exc}")
        say("  verdict:     FAIL -- capture could not start on this machine")
        return False

    say(f"  probe:       connecting to {server}:{port} for up to "
        f"{timeout:g}s ...")
    deadline = time.time() + timeout
    next_probe = 0.0
    try:
        for ev in source.events():
            if ev[0] != "timeout":
                say(f"    capture says: {ev[2]}")
            now = time.time()
            if now >= next_probe:
                next_probe = now + 0.5
                try:
                    socket.create_connection((server, port),
                                             timeout=1).close()
                except OSError:
                    pass
            if source.stats["segments"] >= 4 or now >= deadline:
                break
    finally:
        source.close()

    st = source.stats
    say(f"  capture:     {st['pcap_records']} pcap record(s), linktype "
        f"{linktype_note(st['linktype'])}, {st['segments']} TCP/IPv4 "
        "segment(s) parsed")
    if st["segments"] > 0:
        say("  verdict:     PASS -- the capture chain works on this machine; "
            "if 'live' still sees nothing, the client's traffic is not "
            "reaching this interface/port (check --server/--port/--iface)")
        return True
    if st["pcap_records"] > 0:
        say("  verdict:     FAIL -- packets arrive but none parse as "
            "TCP/IPv4; IPv6 traffic is not supported (the server must be "
            "reachable over IPv4), or this is a parser bug")
    else:
        say("  verdict:     FAIL -- the interface saw none of the probe "
            f"traffic; check --iface/--server/--port (probe target: "
            f"{server}:{port} from this machine)")
    say("  (paste the block above when reporting a live-capture problem)")
    return False
