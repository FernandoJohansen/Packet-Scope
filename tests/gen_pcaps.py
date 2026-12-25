#!/usr/bin/env python3
"""Builds the test captures byte by byte, with the standard library only.

usage: gen_pcaps.py OUTPUT_DIR            write every .pcap
       gen_pcaps.py --corpus CORPUS_DIR   write the fuzzing seeds
       gen_pcaps.py --bench FILE          write one million packets

Naming convention: every packet in a valid_*.pcap file must decode cleanly;
test_prefixes.c relies on it. Only documentation addresses are used.
"""

import ipaddress
import os
import random
import struct
import sys

T0 = 1_704_067_200  # 2024-01-01T00:00:00Z

DLT_ETHERNET, DLT_RAW, DLT_IEEE802_11, DLT_SLL, DLT_SLL2 = 1, 101, 105, 113, 276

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


# ---- DNS ----

A, NS, CNAME, PTR, MX, TXT, AAAA, OPT = 1, 2, 5, 12, 15, 16, 28, 41
QNAME_AT = 12  # the first question starts right after the header


def labels(*parts):
    return b"".join(bytes([len(p)]) + p for p in parts)


def name(text):
    return labels(*text.encode().split(b".")) + b"\0"


def pointer(offset):
    return struct.pack("!H", 0xC000 | offset)


def question(qname, qtype):
    return qname + struct.pack("!HH", qtype, 1)


def record(owner, rtype, rdata, *, ttl=300, rclass=1, rdlength=None):
    length = len(rdata) if rdlength is None else rdlength
    return owner + struct.pack("!HHIH", rtype, rclass, ttl, length) + rdata


def dns(ident, flags, questions=(), answers=(), authority=(), additional=(), counts=None):
    sections = (questions, answers, authority, additional)
    counts = counts or [len(s) for s in sections]
    return struct.pack("!HH4H", ident, flags, *counts) + b"".join(b"".join(s) for s in sections)


QUERY, RESPONSE, NXDOMAIN, TC = 0x0100, 0x8180, 0x8183, 0x0200


def dns_messages():
    """(is response, message) pairs, all valid."""
    q = question(name("example.com"), A)
    com = QNAME_AT + 8  # "com" inside "example.com"
    here = pointer(QNAME_AT)
    reverse = name("10.2.0.192.in-addr.arpa")
    edns = record(b"\0", OPT, b"", rclass=1232, ttl=0)
    longest = labels(b"a" * 63, b"b" * 63, b"c" * 63, b"d" * 61) + b"\0"  # 255 bytes
    many = [record(here, A, packed(f"198.51.100.{i}")) for i in range(1, 36)]
    return [
        (False, dns(0x1001, QUERY, [q], additional=[edns])),
        (True, dns(0x1001, RESPONSE, [q], [record(here, A, packed(SERVER))], additional=[edns])),
        (True, dns(0x1002, RESPONSE, [question(name("www.example.com"), AAAA)], [
            record(here, CNAME, labels(b"web") + pointer(QNAME_AT + 4)),
            record(name("web.example.com"), AAAA, packed(SERVER6))])),
        (True, dns(0x1003, RESPONSE, [question(name("example.com"), MX)], [
            record(here, MX, struct.pack("!H", 10) + labels(b"mail") + here)],
            [record(here, NS, labels(b"ns1") + here)],
            [record(labels(b"ns1") + here, A, packed(DNS_SERVER))])),
        (True, dns(0x1004, RESPONSE, [question(reverse, PTR)], [
            record(here, PTR, name("host.example.com"))])),
        (True, dns(0x1005, RESPONSE, [question(name("example.com"), TXT)], [
            record(here, TXT, labels(b"v=spf1 -all", b"", b'quo"te \\ \x1b[2J\xff'))])),
        (True, dns(0x1006, NXDOMAIN, [question(name("missing.example.com"), A)])),
        (True, dns(0x1007, RESPONSE | TC, [q])),
        # Hostile names: legal on the wire, dangerous on a terminal.
        (False, dns(0x1008, QUERY, [question(labels(b"\x1b[31mred", b"a.b", b"x\ny") + b"\0", A)])),
        (False, dns(0x1009, QUERY, [question(longest, A)])),
        (False, dns(0x100A, QUERY, [question(b"\0", NS)])),  # the root itself
        (True, dns(0x100B, RESPONSE, [q], many)),  # more records than are stored
        (True, dns(0x100C, RESPONSE, [question(name("example.com"), 65)], [
            record(here, 65, b"\0\1\0"), record(pointer(com), A, b"xyz", rclass=3)])),
    ]


def dns_malformed_messages():
    q = question(name("example.com"), A)
    here = pointer(QNAME_AT)
    after = QNAME_AT + len(q)  # where the first answer starts

    def query(qname):
        return dns(0x2000, QUERY, [question(qname, A)])

    def answer(*args, **kw):
        return dns(0x2001, RESPONSE, [q], [record(*args, **kw)])

    return [
        b"",
        b"\x20\x00\x01",  # header cut
        query(here),  # pointer to itself
        query(labels(b"a") + here),  # cycle through its own first label
        answer(pointer(after + 2) + pointer(after), A, b"\0" * 4),  # forward, then back
        query(pointer(0x3FFF)),  # outside the packet
        query(pointer(4)),  # into the header
        query(b"\x40" + b"a" * 64 + b"\0"),  # 64-byte label
        query(b"\x80" + b"a" * 128 + b"\0"),  # reserved label type
        query(labels(b"a" * 63, b"b" * 63, b"c" * 63, b"d" * 62) + b"\0"),  # 256 bytes
        dns(0x2002, RESPONSE, [q], counts=[1, 65535, 65535, 65535]),  # false counts
        dns(0x2003, QUERY, [q], counts=[65535, 0, 0, 0]),
        answer(here, A, b"\0" * 4, rdlength=4000),  # RDATA beyond the packet
        answer(here, A, b"\0" * 3),  # wrong address sizes
        answer(here, AAAA, b"\0" * 4),
        answer(here, CNAME, name("a.example") + b"!"),  # bytes left after the name
        answer(here, CNAME, name("a.example"), rdlength=4),  # name beyond the RDATA
        answer(here, MX, b"\0"),
        answer(here, TXT, b"\x05abc"),  # string beyond the RDATA
        answer(here, TXT, b""),
    ]


def dns_frame(is_response, message):
    if is_response:
        return udp4(DNS_SERVER, CLIENT, 53, 40053, message)
    return udp4(CLIENT, DNS_SERVER, 40053, 53, message)


def dns_captures():
    valid = [dns_frame(*item) for item in dns_messages()]
    # An answer over IPv6, and traffic that --dns must ignore.
    valid.append(ether(ipv6(SERVER6, CLIENT6, UDP, udp(SERVER6, CLIENT6, 53, 40053,
                                                       dns_messages()[1][1])), 0x86DD))
    valid.append(udp4(CLIENT, SERVER, 1111, 2222, b"not dns"))
    whole = dns_frame(True, dns_messages()[3][1])
    return {
        "valid_dns": pcap(valid),
        "dns_malformed": pcap([dns_frame(m[2:3] >= b"\x80", m) for m in dns_malformed_messages()]),
        "dns_cut": pcap([(0, whole[:100], len(whole))]),
    }


# ---- flows ----

def tcp_connection(start, sport, *, reset=False):
    """A whole connection from CLIENT to SERVER port 80."""
    def out(flags, **kw):
        return tcp4(CLIENT, SERVER, sport, 80, flags, **kw)

    def back(flags, **kw):
        return tcp4(SERVER, CLIENT, 80, sport, flags, **kw)

    steps = [out(SYN), back(SYN | ACK), out(ACK), out(PSH | ACK, data=b"G" * 100),
             back(PSH | ACK, data=b"R" * 1000)]
    steps += [back(RST | ACK)] if reset else [out(FIN | ACK), back(FIN | ACK), out(ACK)]
    return [(start + i * 0.01, frame) for i, frame in enumerate(steps)]


def flow_captures():
    packets = tcp_connection(0, 40000) + tcp_connection(1, 40001, reset=True)
    packets += [
        (2.0, tcp4(CLIENT, SERVER, 40002, 80, SYN)),  # never answered
        (2.1, tcp4(CLIENT, SERVER, 40003, 80, SYN)),
        (2.2, tcp4(SERVER, CLIENT, 80, 40003, SYN | ACK)),  # half open
        (2.3, tcp4(SERVER, CLIENT, 80, 40004, SYN | ACK)),  # the SYN was not captured
        (2.4, tcp4(CLIENT, SERVER, 40005, 80, ACK, data=b"middle")),  # neither was the start
        (2.5, udp4(CLIENT, DNS_SERVER, 40000, 53, b"q")),
        (2.6, udp4(DNS_SERVER, CLIENT, 53, 40000, b"answer")),
        (2.7, tcp6(CLIENT6, SERVER6, 40000, 80, SYN)),
        (2.8, tcp6(SERVER6, CLIENT6, 80, 40000, RST | ACK)),
        (2.9, ether(ipv4(CLIENT, SERVER, ICMP, icmp_echo(8, 1, 1)))),  # not a flow
    ]
    packets += tcp_connection(3, 40000)  # the ports of a closed connection, again
    packets += [(400.0, udp4(CLIENT, SERVER, 1, 2, b"late"))]  # everything else is idle by now
    return {"flows": pcap(packets)}


# ---- port scans ----

def scan_packets(ports, step=0.1, start=0.0):
    """SYNs from SCANNER, each one refused: the RST must not hide the scan."""
    packets = []
    for i in range(ports):
        when = start + i * step
        packets.append((when, tcp4(SCANNER, CLIENT, 50000, 1 + i, SYN)))
        packets.append((when + 0.001, tcp4(CLIENT, SCANNER, 1 + i, 50000, RST | ACK)))
    return packets


def scan_captures():
    browsing = [p for i in range(200) for p in tcp_connection(i * 0.1, 41000 + i)]
    browsing.sort(key=lambda packet: packet[0])
    scan6 = [(i * 0.1, tcp6(SERVER6, CLIENT6, 50000, 1 + i, SYN)) for i in range(20)]
    return {
        "scan": pcap(scan_packets(60)),
        "scan_19": pcap(scan_packets(19)),
        "scan_20": pcap(scan_packets(20)),
        "scan_slow": pcap(scan_packets(60, step=1.0)),
        "scan_ipv6": pcap(scan6),
        "scan_none": pcap(browsing),  # 200 connections to the same port
    }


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
        "unsupported_link": pcap([b"\0" * 20], DLT_IEEE802_11),
        "cut_file": pcap(basic_packets())[:-30],  # the file itself ends too early
        "not_a_pcap": b"this is not a capture file",
    }


def corrupted(count, seed=1):
    """Packets with random damage, the same on every run. Every kind goes in."""
    rng = random.Random(seed)
    frames = basic_packets() + vlan_packets() + ipv4_packets() + ipv6_packets()
    # DNS more than once: names are the text that an attacker controls.
    frames += [dns_frame(*item) for item in dns_messages()] * 3
    packets = []
    for i in range(count):
        frame = bytearray(rng.choice(frames))
        for _ in range(rng.choice((1, 1, 2, 8))):
            # The first 14 bytes are the Ethernet header: damage there hides the rest.
            frame[rng.randrange(14, len(frame))] = rng.randrange(256)
        cut = rng.randrange(len(frame) + 1) if rng.random() < 0.2 else len(frame)
        packets.append((i * 0.001, bytes(frame[:cut]), len(frame)))
    return packets


def bench(count):
    """Clean traffic with many connections, for `make bench`."""
    packets = [frame for i in range(1000) for _, frame in tcp_connection(0, 20000 + i)]
    packets += [dns_frame(*item) for item in dns_messages()] * 100
    return pcap([(i * 0.00001, packets[i % len(packets)]) for i in range(count)])


def captures():
    return {**decoder_captures(), **dns_captures(), **flow_captures(), **scan_captures(),
            "corrupted": pcap(corrupted(3000))}


def corpus():
    """Fuzzing seeds. For decode, a first byte with the link type comes before the packet."""
    by_link = [
        (0, basic_packets() + vlan_packets() + ipv4_packets() + ipv6_packets() +
         malformed_packets() + [p[1] for p in truncated_packets()]),
        (1, cooked_packets(sll)),
        (2, cooked_packets(sll2)),
        (3, raw_packets() + malformed_raw_packets()),
    ]
    seeds = {f"decode/link{link}-{i:02}": bytes([link]) + packet
             for link, packets in by_link for i, packet in enumerate(packets)}
    messages = [m for _, m in dns_messages()] + dns_malformed_messages()
    seeds.update({f"dns/message-{i:02}": m for i, m in enumerate(messages)})
    return seeds


def write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)


def main(argv):
    if len(argv) == 3 and argv[1] == "--corpus":
        for name, data in corpus().items():
            write(os.path.join(argv[2], name), data)
        return 0
    if len(argv) == 3 and argv[1] == "--bench":
        write(argv[2], bench(1_000_000))
        return 0
    if len(argv) == 2 and not argv[1].startswith("-"):
        for name, data in captures().items():
            write(os.path.join(argv[1], name + ".pcap"), data)
        return 0
    sys.stderr.write(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
