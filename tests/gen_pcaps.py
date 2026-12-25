#!/usr/bin/env python3
"""Builds the test captures byte by byte, with the standard library only.

usage: gen_pcaps.py OUTPUT_DIR            write every .pcap
       gen_pcaps.py --corpus CORPUS_DIR   write the fuzzing seeds

Naming convention: every packet in a valid_*.pcap file must decode cleanly;
test_prefixes.c relies on it. Only documentation addresses are used.
"""

import ipaddress
import os
import struct
import sys

T0 = 1_704_067_200  # 2024-01-01T00:00:00Z

DLT_ETHERNET, DLT_RAW, DLT_SLL, DLT_USER0, DLT_SLL2 = 1, 101, 113, 147, 276

MAC_A = bytes.fromhex("02000000000a")
MAC_B = bytes.fromhex("02000000000b")
MAC_BROADCAST = b"\xff" * 6

CLIENT, CLIENT2, DNS_SERVER = "192.0.2.10", "192.0.2.11", "192.0.2.53"
SERVER, SCANNER = "198.51.100.80", "198.51.100.66"
CLIENT6, SERVER6 = "2001:db8::10", "2001:db8::80"

FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10
ICMP, TCP, UDP, ICMPV6 = 1, 6, 17, 58


# ---- checksums and layers ----

def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def packed(address):
    return ipaddress.ip_address(address).packed


def with_checksum(segment, offset, src, dst, proto):
    """Fills in the transport checksum, pseudo-header included."""
    pseudo = packed(src) + packed(dst) + struct.pack("!II", len(segment), proto)
    value = checksum(pseudo + segment)
    return segment[:offset] + struct.pack("!H", value or 0xFFFF) + segment[offset + 2:]


def ether(payload, ethertype=0x0800, src=MAC_A, dst=MAC_B, pad=True):
    frame = dst + src + struct.pack("!H", ethertype) + payload
    return frame.ljust(60, b"\0") if pad else frame


def vlan(tags, inner_type, payload):
    """tags is a list of (tpid, vlan id). Returns (outer ethertype, bytes)."""
    types = [tpid for tpid, _ in tags[1:]] + [inner_type]
    body = b"".join(struct.pack("!HH", vid, t) for (_, vid), t in zip(tags, types))
    return tags[0][0], body + payload


def ipv4(src, dst, proto, payload, *, options=b"", ident=1, frag=0, total=None, ihl=None,
         version=4, bad_checksum=False):
    header_len = 20 + len(options)
    ihl = header_len // 4 if ihl is None else ihl
    total = header_len + len(payload) if total is None else total
    header = struct.pack("!BBHHHBBH4s4s", version << 4 | ihl, 0, total, ident, frag, 64, proto, 0,
                         packed(src), packed(dst)) + options
    value = 0xBAD0 if bad_checksum else checksum(header)
    return header[:10] + struct.pack("!H", value) + header[12:] + payload


def ipv6(src, dst, proto, payload, *, length=None, version=6):
    length = len(payload) if length is None else length
    return struct.pack("!IHBB16s16s", version << 28, length, proto, 64, packed(src),
                       packed(dst)) + payload


def tcp(src, dst, sport, dport, flags, *, seq=1000, ack=0, data=b"", options=b"", doff=None):
    doff = 5 + len(options) // 4 if doff is None else doff
    segment = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, doff << 4, flags, 64240, 0,
                          0) + options + data
    return with_checksum(segment, 16, src, dst, TCP)


def udp(src, dst, sport, dport, data, *, length=None):
    length = 8 + len(data) if length is None else length
    return with_checksum(struct.pack("!HHHH", sport, dport, length, 0) + data, 6, src, dst, UDP)


def tcp4(src, dst, sport, dport, flags, **kw):
    return ether(ipv4(src, dst, TCP, tcp(src, dst, sport, dport, flags, **kw)))


def udp4(src, dst, sport, dport, data, **kw):
    return ether(ipv4(src, dst, UDP, udp(src, dst, sport, dport, data, **kw)))


def tcp6(src, dst, sport, dport, flags, **kw):
    return ether(ipv6(src, dst, TCP, tcp(src, dst, sport, dport, flags, **kw)), 0x86DD)


def icmp_echo(kind, ident, seq, data=b"ping"):
    body = struct.pack("!BBHHH", kind, 0, 0, ident, seq) + data
    return body[:2] + struct.pack("!H", checksum(body)) + body[4:]


def icmpv6(src, dst, kind, body):
    return with_checksum(struct.pack("!BBH", kind, 0, 0) + body, 2, src, dst, ICMPV6)


def arp(operation, smac, sip, tmac, tip, *, htype=1, hlen=6):
    return struct.pack("!HHBBH", htype, 0x0800, hlen, 4, operation) + smac + packed(
        sip) + tmac + packed(tip)


# ---- pcap files ----

def pcap(packets, linktype=DLT_ETHERNET):
    """packets: bytes, or (seconds, bytes), or (seconds, bytes, original length)."""
    out = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, linktype)]
    for i, item in enumerate(packets):
        if isinstance(item, bytes):
            item = (i * 0.001, item)
        when, data = item[0], item[1]
        original = item[2] if len(item) > 2 else len(data)
        micros = round(when * 1_000_000)
        out.append(struct.pack("<IIII", T0 + micros // 1_000_000, micros % 1_000_000, len(data),
                               original))
        out.append(data)
    return b"".join(out)


# ---- decoder captures ----

def basic_packets():
    c, s = CLIENT, SERVER
    return [
        ether(arp(1, MAC_A, c, b"\0" * 6, "192.0.2.1"), 0x0806, dst=MAC_BROADCAST),
        ether(arp(2, MAC_B, "192.0.2.1", MAC_A, c), 0x0806, src=MAC_B, dst=MAC_A),
        tcp4(c, s, 40000, 443, SYN, seq=100, options=b"\x02\x04\x05\xb4"),
        tcp4(s, c, 443, 40000, SYN | ACK, seq=500, ack=101),
        tcp4(c, s, 40000, 443, ACK, seq=101, ack=501),
        tcp4(c, s, 40000, 443, PSH | ACK, seq=101, ack=501, data=b"hello \x1b[31mred"),
        tcp4(c, s, 40000, 443, FIN | ACK, seq=114, ack=501),
        udp4(c, s, 5000, 6000, b"x"),
        ether(ipv4(c, s, ICMP, icmp_echo(8, 7, 1))),
        ether(ipv4(s, c, ICMP, icmp_echo(0, 7, 1))),
        tcp6(CLIENT6, SERVER6, 40001, 80, SYN),
        ether(ipv6(CLIENT6, SERVER6, ICMPV6,
                   icmpv6(CLIENT6, SERVER6, 128, struct.pack("!HH", 9, 2) + b"abcd")), 0x86DD),
        ether(ipv6(CLIENT6, "2001:db8::1", ICMPV6,
                   icmpv6(CLIENT6, "2001:db8::1", 135, b"\0" * 4 + packed("2001:db8::1"))),
              0x86DD),
        # Wrong checksum, as seen with checksum offload: must not be an error.
        ether(ipv4(c, s, UDP, udp(c, s, 5000, 6000, b"offload"), bad_checksum=True)),
        # Protocols without a decoder.
        ether(ipv4(c, s, 47, b"\0\0\x08\0")),
        ether(b"\x02\x07" + b"\0" * 44, 0x88CC),
        ether(b"\x42\x42\x03" + b"\0" * 35, 38),
        ether(arp(1, b"\1\2\3\4", c, b"\0" * 4, "192.0.2.1", htype=7, hlen=4), 0x0806),
    ]


def vlan_packets():
    inner = ipv4(CLIENT, SERVER, UDP, udp(CLIENT, SERVER, 1111, 2222, b"tagged"))

    def tagged(tags):
        ethertype, body = vlan(tags, 0x0800, inner)
        return ether(body, ethertype)

    q, ad = 0x8100, 0x88A8
    return [
        tagged([(q, 10)]),
        tagged([(q, 0xE00A)]),  # priority bits set: still VLAN 10
        tagged([(ad, 100), (q, 20)]),
        tagged([(ad, 1), (q, 2), (q, 3), (q, 4)]),  # exactly at the limit
    ]


def ipv4_packets():
    c, s = CLIENT, SERVER
    datagram = udp(c, s, 3333, 4444, b"A" * 40)
    segment = tcp(c, s, 40000, 80, ACK, options=b"\x01" * 40)
    more = 0x2000
    return [
        ether(ipv4(c, s, UDP, udp(c, s, 1, 2, b"opts"), options=b"\x01" * 4)),
        ether(ipv4(c, s, TCP, segment, options=b"\x01" * 40)),  # both headers at maximum size
        ether(ipv4(c, s, UDP, datagram[:24], ident=0x77, frag=more)),
        ether(ipv4(c, s, UDP, datagram[24:32], ident=0x77, frag=more | 3)),
        ether(ipv4(c, s, UDP, datagram[32:], ident=0x77, frag=4)),
        ether(ipv4(c, s, UDP, udp(c, s, 1, 2, b""), frag=0x4000)),  # DF is not a fragment
        ether(ipv4(c, s, TCP, b"\0" * 4, ident=0x78, frag=2)),  # would be a bogus TCP header
    ]


def ipv6_packets():
    c, s = CLIENT6, SERVER6
    datagram = udp(c, s, 3333, 4444, b"B" * 24)
    pad = b"\x01\x04\0\0\0\0"

    def ext(following, units=0):
        return bytes([following, units]) + pad + b"\0" * (8 * units)

    def frame(first, payload):
        return ether(ipv6(c, s, first, payload), 0x86DD)

    auth = bytes([UDP, 4]) + b"\0" * 22
    return [
        frame(0, ext(UDP) + datagram),
        frame(0, ext(60) + ext(43, 1) + ext(UDP) + datagram),
        frame(51, auth + datagram),
        frame(44, struct.pack("!BBHI", UDP, 0, 1, 0xABCD) + datagram[:16]),
        frame(44, struct.pack("!BBHI", UDP, 0, 16, 0xABCD) + datagram[16:]),
        frame(59, b""),  # no next header
        frame(50, b"\0" * 16),  # ESP: encrypted, nothing to decode
        frame(60, ext(60) * 7 + ext(UDP) + datagram),  # exactly at the limit
    ]


def sll(ethertype, payload):
    return struct.pack("!HHH8sH", 0, 1, 6, MAC_A + b"\0\0", ethertype) + payload


def sll2(ethertype, payload):
    return struct.pack("!HHIHBB8s", ethertype, 0, 2, 1, 0, 6, MAC_A + b"\0\0") + payload


def cooked_packets(wrap):
    v4 = ipv4(CLIENT, SERVER, UDP, udp(CLIENT, SERVER, 1111, 2222, b"cooked"))
    v6 = ipv6(CLIENT6, SERVER6, TCP, tcp(CLIENT6, SERVER6, 40001, 80, SYN))
    return [wrap(0x0800, v4), wrap(0x86DD, v6), wrap(0x0806, arp(1, MAC_A, CLIENT, b"\0" * 6,
                                                                  "192.0.2.1"))]


def raw_packets():
    return [
        ipv4(CLIENT, SERVER, UDP, udp(CLIENT, SERVER, 1111, 2222, b"raw")),
        ipv6(CLIENT6, SERVER6, TCP, tcp(CLIENT6, SERVER6, 40001, 80, SYN)),
    ]


def malformed_packets():
    """Complete packets whose fields lie. The comment tells the expected mark."""
    c, s, c6, s6 = CLIENT, SERVER, CLIENT6, SERVER6
    datagram = udp(c, s, 1, 2, b"data")
    five_tags = vlan([(0x8100, i) for i in range(1, 6)], 0x0800, ipv4(c, s, UDP, datagram))
    dest = bytes([60, 0, 1, 4, 0, 0, 0, 0])

    def v4(*args, **kw):
        return ether(ipv4(c, s, *args, **kw))

    def v6(first, payload, **kw):
        return ether(ipv6(c6, s6, first, payload, **kw), 0x86DD)

    return [
        ether(five_tags[1], five_tags[0]),  # vlan: too many tags
        v4(UDP, datagram, version=5),  # ipv4: wrong version
        v4(UDP, datagram, ihl=4),  # ipv4: header length below the minimum
        v4(UDP, datagram, ihl=15),  # ipv4: header longer than the packet
        v4(UDP, datagram, total=19),  # ipv4: total length below the header
        v4(UDP, datagram, total=1500),  # ipv4: truncated, declares more than was captured
        v4(UDP, datagram, total=24),  # udp: header does not fit in the total length
        v4(UDP, udp(c, s, 1, 2, b"data", length=7)),  # udp: length below the header
        v4(UDP, udp(c, s, 1, 2, b"data", length=900)),  # udp: length beyond the IP packet
        v4(TCP, tcp(c, s, 1, 2, SYN, doff=4)),  # tcp: data offset below the minimum
        v4(TCP, tcp(c, s, 1, 2, SYN, doff=15)),  # tcp: options beyond the IP packet
        v4(TCP, tcp(c, s, 1, 2, SYN)[:8], frag=0x2000),  # tcp: tiny first fragment
        v4(ICMP, b"\x08\0\0\0"),  # icmp: header does not fit
        v6(UDP, datagram, version=4),  # ipv6: wrong version
        v6(UDP, datagram, length=4),  # udp: header does not fit
        v6(0, b"\x11\xff" + b"\0" * 6),  # ipv6: extension longer than the packet
        v6(60, dest * 9),  # ipv6: extension chain above the limit
        v6(51, b"\x11\0" + b"\0" * 30),  # ipv6: impossible authentication header length
        v6(ICMPV6, b"\x80\0\0\0"),  # icmpv6: echo without a body
    ]


def malformed_raw_packets():
    return [b"\x00" * 40, b"\xff" * 40]  # link: IP version is neither 4 nor 6


def truncated_packets():
    """Valid packets cut short by the capture (caplen < len), in every layer."""
    options = tcp4(CLIENT, SERVER, 40000, 443, SYN, options=b"\x02\x04\x05\xb4" * 3)
    data = tcp4(CLIENT, SERVER, 40000, 443, PSH | ACK, data=b"D" * 50)
    datagram = udp4(CLIENT, SERVER, 1, 2, b"E" * 50)
    ping = ether(ipv4(CLIENT, SERVER, ICMP, icmp_echo(8, 7, 1)))
    tagged = ether(vlan([(0x8100, 10)], 0x0800, b"\0" * 46)[1], 0x8100)
    request = ether(arp(1, MAC_A, CLIENT, b"\0" * 6, "192.0.2.1"), 0x0806)
    extended = ether(ipv6(CLIENT6, SERVER6, 0, bytes([UDP, 0, 1, 4, 0, 0, 0, 0]) +
                          udp(CLIENT6, SERVER6, 1, 2, b"F" * 20)), 0x86DD)
    with_options = ether(ipv4(CLIENT, SERVER, UDP, udp(CLIENT, SERVER, 1, 2, b"G" * 20),
                              options=b"\x01" * 8))
    cuts = [
        (data, 0), (data, 13), (tagged, 16), (request, 20), (request, 41), (data, 33),
        (with_options, 38), (data, 53), (options, 60), (data, 80), (datagram, 41),
        (datagram, 60), (ping, 40), (extended, 50), (extended, 58), (extended, 69),
    ]
    return [(i * 0.001, frame[:cut], len(frame)) for i, (frame, cut) in enumerate(cuts)]


def decoder_captures():
    return {
        "valid_basic": pcap(basic_packets()),
        "valid_vlan": pcap(vlan_packets()),
        "valid_ipv4": pcap(ipv4_packets()),
        "valid_ipv6": pcap(ipv6_packets()),
        "valid_sll": pcap(cooked_packets(sll), DLT_SLL),
        "valid_sll2": pcap(cooked_packets(sll2), DLT_SLL2),
        "valid_raw": pcap(raw_packets(), DLT_RAW),
        "malformed": pcap(malformed_packets()),
        "malformed_raw": pcap(malformed_raw_packets(), DLT_RAW),
        "truncated": pcap(truncated_packets()),
        "empty": pcap([]),
        "unsupported_link": pcap([b"\0" * 20], DLT_USER0),
        "cut_file": pcap(basic_packets())[:-30],  # the file itself ends too early
        "not_a_pcap": b"this is not a capture file",
    }


def captures():
    return decoder_captures()


def write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)


def main(argv):
    if len(argv) == 2:
        for name, data in captures().items():
            write(os.path.join(argv[1], name + ".pcap"), data)
        return 0
    sys.stderr.write(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
