#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Offline reports for captures you are authorized to inspect. Python 3.9+.

    py cap_report.py "*" --strings
    py cap_report.py "*.cap" "*.pcapng" --ssid "Home" --strings
    py cap_report.py captures.zip --ssid "Home Office" --utc
    py cap_report.py sample.cap --ssid "Office,Guest,Lab" --date 2026-12-12
    py cap_report.py captures.zip --ssid "Office" "Guest" "Lab" --strings

Each command builds the AP inventory and the full report in one run.
Optional ap_inventory.csv and test_macs.txt beside the captures are loaded
automatically. Use --no-auto-settings to ignore saved settings.

No live interface, DNS lookup, key handling, decryption or third-party modules.
With no arguments, use the optional desktop file picker.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import csv
import glob
import html
import re
import struct
import sys
import tempfile
import xml.etree.ElementTree as ET
import zipfile
import zlib
from bisect import bisect_left
from contextlib import contextmanager
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote

PCAP = {b"\xd4\xc3\xb2\xa1": "<", b"\x4d\x3c\xb2\xa1": "<",
        b"\xa1\xb2\xc3\xd4": ">", b"\xa1\xb2\x3c\x4d": ">"}
SHB = b"\x0a\x0d\x0d\x0a"
LIMIT = 16 * 1024 * 1024
WLAN = {105, 127}  # native 802.11, Radiotap
LINKS = WLAN | {0, 1, 101, 108, 113, 228, 229, 276}
PORTS = {53: "DNS", 137: "NBNS", 5353: "mDNS", 5355: "LLMNR"}


# Capture format identifiers from hcxdumptool's pcapng.h and option-codes.md.
# https://sources.debian.org/src/hcxdumptool/6.3.5-1/include/pcapng.h/
HCX_MAGIC = bytes.fromhex("2ace46a179a07233833727ab5933b36245371147a7cf327f8d69c080895e5e98")
HCX_BLOCKS = {0x00000BAD, 0x40000BAD}
PCAPNG_CUSTOM_OPTIONS = {2988, 2989, 19372, 19373}
HCX_ROLES = {0xF29B: "Test AP", 0xF29E: "Test station"}


def pcapng_options(data, order, pos=0, strict=False):
    while pos + 4 <= len(data):
        code, size = struct.unpack_from(order + "HH", data, pos)
        pos += 4
        if not code:
            return
        end = pos + size
        if end > len(data):
            if strict:
                raise ValueError("Invalid pcapng option length.")
            return
        yield code, data[pos:end]
        pos += (size + 3) & ~3


class CaptureTestAddresses:
    """Track only exact test addresses documented by the capture writer."""

    def __init__(self):
        self.section = 0
        self.interface = 0
        self.addresses = defaultdict(set)

    def read_options(self, options, container):
        for code, value in options:
            if code in HCX_ROLES and unicast(value):
                self.addresses[self.section].add((code, value, container))

    def read_tagged(self, data, order, container):
        pen = HCX_MAGIC[:4]
        if data[:4] in (pen, pen[::-1]) and data[4:36] == HCX_MAGIC:
            self.read_options(pcapng_options(data, order, 36), container)

    def section_header(self, body, order):
        options = list(pcapng_options(body, order, 16))
        for code, data in options:
            if code in PCAPNG_CUSTOM_OPTIONS:
                self.read_tagged(data, order, "Section header option")
        # Early releases wrote their private fields directly into the SHB.
        if any(code == 4 and data.partition(b"\0")[0].lower().split()[:1] == [b"hcxdumptool"]
               for code, data in options):
            self.read_options(options, "Legacy section header")

    def current_macs(self, section):
        entries = self.addresses.get(section, ())
        return ({value for code, value, _ in entries if code == 0xF29B},
                {value for code, value, _ in entries if code == 0xF29E})

    def rows(self, source):
        for section, entries in sorted(self.addresses.items()):
            by_role = defaultdict(set)
            for code, value, container in entries:
                by_role[code, value].add(container)
            for (code, value), origins in sorted(by_role.items()):
                yield source, section, HCX_ROLES[code], mac(value), " / ".join(sorted(origins))


def exact(f, n):
    b = f.read(n)
    if len(b) != n:
        raise ValueError(f"Truncated capture near byte {f.tell()}.")
    return b


def interface_clock(body, order):
    """pcapng IDB options: ticks per second and signed offset in seconds."""
    rate, offset = 1_000_000, 0
    for code, value in pcapng_options(body, order, 8, strict=True):
        if code == 9:
            if len(value) != 1:
                raise ValueError("Invalid pcapng timestamp resolution.")
            scale = value[0]
            rate = (1 << (scale & 127)) if scale & 128 else 10 ** scale
        elif code == 14:
            if len(value) != 8:
                raise ValueError("Invalid pcapng interface timestamp offset.")
            offset = struct.unpack(order + "q", value)[0]
    return rate, offset


def capture_datetime(us, utc):
    if us is None:
        return None
    try:
        dt = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=us)
        return dt if utc else dt.astimezone()
    except (OSError, OverflowError, ValueError):
        return None


def display_time(us, utc=False):
    dt = capture_datetime(us, utc)
    return dt.isoformat(sep=" ", timespec="microseconds") if dt is not None else "N/A"


def packets(path, capture_tags=None, *, read_tags=False):
    """Stream (link type, captured bytes, epoch microseconds or None). Never trust file-supplied sizes."""
    if capture_tags is not None:
        capture_tags.section = 0
        capture_tags.interface = 0
    with path.open("rb") as f:
        magic = exact(f, 4)
        if magic in PCAP:
            order = PCAP[magic]
            nanos = struct.unpack(order + "I", magic)[0] == 0xA1B23C4D
            scale = 1_000_000_000 if nanos else 1_000_000
            major, _, _, _, _, link = struct.unpack(order + "HHIIII", exact(f, 20))
            if major != 2:
                raise ValueError("Unsupported pcap version.")
            while True:
                rec = f.read(16)
                if not rec:
                    return
                if len(rec) != 16:
                    raise ValueError("Incomplete pcap record header.")
                seconds, fraction, size, _ = struct.unpack(order + "IIII", rec)
                if size > LIMIT:
                    raise ValueError("Invalid or oversized pcap record.")
                stamp = (seconds * 1_000_000 + (fraction // 1000 if nanos else fraction)
                         if fraction < scale else None)
                yield link & 0xFFFF, exact(f, size), stamp
        if magic != SHB:
            raise ValueError("Expected a pcap or pcapng capture. A .cap suffix alone is insufficient.")
        f.seek(0)
        interfaces = []
        while True:
            start = f.tell()
            hdr = f.read(8)
            if not hdr:
                return
            if len(hdr) != 8:
                raise ValueError("Incomplete pcapng block header.")
            if hdr[:4] == SHB:
                bom = exact(f, 4)
                order = {b"\x1a\x2b\x3c\x4d": ">", b"\x4d\x3c\x2b\x1a": "<"}.get(bom)
                if not order:
                    raise ValueError("Invalid pcapng byte order.")
                interfaces.clear()
                if capture_tags is not None:
                    capture_tags.section += 1
                f.seek(-4, 1)
            kind, size = struct.unpack(order + "II", hdr)
            if size < 12 or size % 4:
                raise ValueError(f"Invalid pcapng block size at byte {start}.")
            if kind in (1, 2, 3, 6, 0x0A0D0D0A):
                if size > LIMIT + 4096:
                    raise ValueError("Oversized pcapng packet or header block.")
                body = exact(f, size - 12)
            elif read_tags and capture_tags is not None and kind in HCX_BLOCKS and size <= 65536:
                body = exact(f, size - 12)
            else:
                f.seek(size - 12, 1)  # skip comments, statistics and other metadata
            if exact(f, 4) != hdr[4:]:
                raise ValueError(f"Bad pcapng length trailer at byte {start}.")
            if kind == 0x0A0D0D0A:
                if len(body) < 16 or struct.unpack_from(order + "H", body, 4)[0] != 1:
                    raise ValueError("Unsupported or damaged pcapng section.")
                if read_tags and capture_tags is not None:
                    capture_tags.section_header(body, order)
            elif read_tags and capture_tags is not None and kind in HCX_BLOCKS and size <= 65536:
                capture_tags.read_tagged(body, order, "Custom block")
            elif kind == 1:
                if len(body) < 8:
                    raise ValueError("Incomplete pcapng interface.")
                link, _, snap = struct.unpack_from(order + "HHI", body)
                interfaces.append((link, snap, *interface_clock(body, order)))
            elif kind in (2, 3, 6):
                offset = 4 if kind == 3 else 20
                if len(body) < offset:
                    raise ValueError(f"Incomplete packet block at byte {start}.")
                if kind == 3:
                    idx = 0
                    n = struct.unpack_from(order + "I", body)[0]
                else:
                    idx = struct.unpack_from(order + ("H" if kind == 2 else "I"), body)[0]
                    n = struct.unpack_from(order + "I", body, 12)[0]
                if idx >= len(interfaces):
                    raise ValueError(f"Unknown pcapng interface at byte {start}.")
                link, snap, rate, correction = interfaces[idx]
                stamp = None  # Simple Packet Blocks have no timestamp.
                if kind != 3:
                    high, low = struct.unpack_from(order + "II", body, 4)
                    ticks = (high << 32) | low
                    stamp = correction * 1_000_000 + ticks * 1_000_000 // rate
                if kind == 3 and snap:
                    n = min(n, snap)
                if n > LIMIT or offset + n > len(body):
                    raise ValueError(f"Invalid packet length at byte {start}.")
                if capture_tags is not None:
                    capture_tags.interface = idx
                yield link, body[offset:offset + n], stamp


def u16(b, i=0):
    return struct.unpack_from("!H", b, i)[0]


def le16(b, i=0):
    return struct.unpack_from("<H", b, i)[0]


def channel(freq):
    if freq == 2484:
        return 14
    if freq == 5935:
        return 2
    for low, high, base in ((2412, 2472, 2407), (4910, 4980, 4000),
                            (5005, 5920, 5000), (5955, 7115, 5950)):
        if low <= freq <= high and (freq - base) % 5 == 0:
            return (freq - base) // 5
    return 0


def wifi_frame(link, b):
    """Strip Radiotap, including extended bitmaps, TSFT alignment and optional FCS."""
    if link == 105:
        return b, 0, False
    if len(b) < 8 or b[0]:
        return b"", 0, False
    end = le16(b, 2)
    if not 8 <= end <= len(b):
        return b"", 0, False
    bits, pos = b[4], 8
    while b[pos - 1] & 128:
        pos += 4
        if pos > end:
            return b"", 0, False
    if bits & 1:
        pos = ((pos + 7) & ~7) + 8
    flags = b[pos] if bits & 2 and pos < end else 0
    if flags & 0x40:
        return b"", 0, False
    pos += bool(bits & 2) + bool(bits & 4)
    pos = (pos + 1) & ~1
    freq = le16(b, pos) if bits & 8 and pos + 4 <= end else 0
    return b[end:-4] if flags & 0x10 else b[end:], freq, bool(flags & 0x20)


def unicast(mac):
    return len(mac) == 6 and not (mac[0] & 1) and any(mac)


def profile_elements(data, offset=0):
    """Read a complete bounded sequence of 802.11 information elements."""
    result = []
    while offset < len(data):
        if offset + 2 > len(data):
            return None
        kind, length = data[offset:offset+2]
        offset += 2
        end = offset + length
        if end > len(data):
            return None
        result.append((kind, data[offset:end]))
        offset = end
    return result


def nontransmitted_profiles(transmitter, elements, primary):
    """Decode complete Nontransmitted BSSID Profiles from Multiple BSSID IEs."""
    widths = {v[0] for v in elements if v}
    if len(widths) != 1:
        return
    width = next(iter(widths))
    if not 1 <= width <= 8:
        return

    # IEEE 802.11 Multiple BSSID. See cfg80211_gen_new_bssid in Linux.
    mask = (1 << width) - 1
    last = transmitter[-1]
    profiles = defaultdict(set)
    for value in elements:
        if not value:
            continue
        subelements = profile_elements(value, 1)
        if subelements is None:
            continue
        for kind, body in subelements:
            if kind != 0 or not body.startswith(b"\x53\x02"):
                continue
            fields = profile_elements(body)
            if fields is None:
                continue
            indexes = [v for tag, v in fields if tag == 85]
            ssids = [v for tag, v in fields if tag == 0]
            if len(indexes) != 1 or len(indexes[0]) not in (1, 3) or len(ssids) != 1:
                continue
            index = indexes[0][0]
            if not 1 <= index <= mask or len(ssids[0]) > 32:
                continue
            child = transmitter[:-1] + bytes([(last & ~mask) | ((last + index) & mask)])
            if not unicast(child):
                continue
            ssid = ssids[0] if any(ssids[0]) else b""
            # A count must be present in the profile itself.
            loads = {le16(v) for tag, v in fields if tag == 11 and len(v) in (4, 5)}
            load = next(iter(loads)) if len(loads) == 1 else None
            profiles[child].add((ssid, load))

    for child, entries in profiles.items():
        ssids = {entry[0] for entry in entries}
        if len(ssids) != 1:
            continue
        loads = {entry[1] for entry in entries}
        yield child, next(iter(ssids)), primary, next(iter(loads)) if len(loads) == 1 else None


def advertisement(b, profiles=None):
    """Only AP-originated beacons and probe responses identify network names."""
    if (len(b) < 36 or b[0] not in (0x80, 0x50) or b[1] & 0x43
            or b[10:16] != b[16:22] or not unicast(b[16:22]) or b[34] & 2):
        return None
    pos, name, ds, ht, he = 36, None, 0, 0, 0
    station_count = None
    conflicting_counts = False
    groups = []
    while pos + 2 <= len(b):
        tag, n = b[pos], b[pos + 1]
        pos += 2
        if pos + n > len(b):
            break
        v = b[pos:pos+n]
        pos += n
        if tag == 0 and n <= 32 and name is None:
            name = v if any(v) else b""
        elif tag == 3 and n == 1:
            ds = v[0]
        elif tag == 11 and n in (4, 5):
            count = le16(v)
            if station_count is not None and count != station_count:
                conflicting_counts = True
            station_count = count
        elif tag == 61 and n >= 1:
            ht = v[0]
        elif tag == 71 and profiles is not None:
            groups.append(v)
        elif tag == 255 and n >= 12 and v[0] == 36:
            # HE Operation, optional VHT Operation and Max Co-Hosted BSSID.
            p = int.from_bytes(v[1:4], "little")
            i = 7 + (3 if p & 0x4000 else 0) + bool(p & 0x8000)
            if p & 0x20000 and i + 5 <= n:
                he = v[i]
    primary = he or ht or ds
    if not 1 <= primary <= 233:
        primary = 0
    bssid = b[16:22]
    if groups:
        profiles.extend(nontransmitted_profiles(bssid, groups, primary))
    return bssid, name, primary, None if conflicting_counts else station_count


def text_value(raw):
    """Keep printable Unicode but escape line breaks, terminal and bidi controls."""
    s = raw.decode("utf-8", "backslashreplace")
    return "".join(ch if ch.isprintable() or ch in "\u200c\u200d"
                   else ascii(ch)[1:-1] for ch in s)


def dns_labels(msg, pos):
    """RFC 1035 labels. Limit pointer traversal and expanded name length."""
    out, after, size = [], None, 1
    for _ in range(160):
        if pos >= len(msg):
            break
        n = msg[pos]
        if n == 0:
            return out, after if after is not None else pos + 1
        if n & 0xC0 == 0xC0 and pos + 1 < len(msg):
            ptr = u16(msg, pos) & 0x3FFF
            if not 12 <= ptr < pos:
                break
            if after is None:
                after = pos + 2
            pos = ptr
        else:
            size += n + 1
            if n > 63 or pos + n + 1 > len(msg) or size > 255:
                break
            out.append(msg[pos+1:pos+n+1])
            pos += n + 1
    raise ValueError("Malformed DNS name")


TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX",
         16: "TXT", 28: "AAAA", 33: "SRV", 64: "SVCB", 65: "HTTPS", 255: "ANY"}
NB_OPS = {0: "Query", 5: "Register", 6: "Release", 8: "Refresh",
          9: "Refresh", 15: "Multi-home register"}


def questions(msg, proto):
    if len(msg) < 12 or msg[2] & 0x80:
        return  # the question in a response is not a new request
    count, opcode = u16(msg, 4), (msg[2] >> 3) & 15
    if not 1 <= count <= 128 or (opcode and proto != "NBNS"):
        return
    pos = 12
    for _ in range(count):
        try:
            labels, pos = dns_labels(msg, pos)
        except ValueError:
            return
        if pos + 4 > len(msg):
            return
        qtype, qclass = u16(msg, pos), u16(msg, pos + 2) & 0x7FFF
        pos += 4
        if not qclass:
            continue
        parts = [text_value(v).replace(".", r"\.") for v in labels]
        action, kind = "Query", TYPES.get(qtype, "TYPE" + str(qtype))
        if proto == "NBNS":
            if (opcode not in NB_OPS or qtype not in (32, 33) or not labels
                    or not re.fullmatch(b"[A-Pa-p]{32}", labels[0])):
                continue
            # RFC 1002 first-level encoding: two characters per octet.
            x = labels[0].upper()
            raw = bytes((a - 65) * 16 + b - 65 for a, b in zip(x[::2], x[1::2]))
            parts[0] = text_value(raw[:15].rstrip(b" \0")) + f"<{raw[15]:02X}>"
            action, kind = NB_OPS[opcode], "NB" if qtype == 32 else "NBSTAT"
        yield proto, action, kind, ".".join(parts) or "."


def datagram(link, b):
    """Return one unfragmented TCP/UDP payload. No stream reassembly."""
    if link in (0, 108):  # loopback
        b, link = b[4:], 101
    if link in (101, 228, 229):
        et = {4: 0x0800, 6: 0x86DD}.get(b[0] >> 4) if b else None
    else:
        if link == 1:
            offset, length = 12, 14
        elif link == 113:
            offset, length = 14, 16
        elif link == 276:
            offset, length = 0, 20
        elif link in WLAN and b.startswith((b"\xaa\xaa\x03\x00\x00\x00",
                                           b"\xaa\xaa\x03\x00\x00\xf8")):
            offset, length = 6, 8
        else:
            return
        if len(b) < length:
            return
        et, b = u16(b, offset), b[length:]
        for _ in range(4):
            if et not in (0x8100, 0x88A8, 0x9100) or len(b) < 4:
                break
            et, b = u16(b, 2), b[4:]
    if et == 0x0800 and len(b) >= 20 and b[0] >> 4 == 4:
        start, end, proto = (b[0] & 15) * 4, u16(b, 2), b[9]
        if start < 20 or u16(b, 6) & 0x3FFF:
            return
    elif et == 0x86DD and len(b) >= 40 and b[0] >> 4 == 6:
        start, end, proto = 40, 40 + u16(b, 4), b[6]
        for _ in range(12):
            if proto not in (0, 43, 60, 51):
                break
            if start + 2 > min(end, len(b)):
                return
            size = (b[start+1] + 2) * 4 if proto == 51 else (b[start+1] + 1) * 8
            proto, start = b[start], start + size
    else:
        return
    seg = b[start:end]
    if proto == 17 and len(seg) >= 8 and u16(seg, 4) >= 8:
        payload = seg[8:u16(seg, 4)]
    elif proto == 6 and len(seg) >= 20 and seg[12] >> 4 >= 5:
        payload = seg[(seg[12] >> 4) * 4:]
    else:
        return
    if payload:
        return proto, u16(seg), u16(seg, 2), payload


def messages(proto, buf):
    if proto == 17:
        yield buf
    else:
        pos = 0
        while pos + 2 <= len(buf):
            n = u16(buf, pos)
            pos += 2
            if n < 12 or pos + n > len(buf):
                return
            yield buf[pos:pos+n]
            pos += n


def llc_payloads(b, padded):
    """Yield clear 802.11 data, including QoS and A-MSDU subframes."""
    if b[1] & 0x44 or b[22] & 15:  # protected or fragmented
        return
    qos = bool(b[0] & 0x80)
    if qos and len(b) < 26:
        return
    start = 24
    if qos:
        start += 2 + (4 if b[1] & 128 else 0)
    if padded:
        start = (start + 3) & ~3
    if not qos or not (b[24] & 128):
        yield b[start:]
        return
    while start + 14 <= len(b):
        end = start + 14 + u16(b, start+12)
        if end > len(b):
            return
        yield b[start+14:end]
        start += (end - start + 3) & ~3


def mac(b):
    return b.hex(":").upper() if b else ""


def series(values, empty="?"):
    return ", ".join(map(str, sorted(values))) or empty


@dataclass
class Station:
    up: int = 0
    down: int = 0
    accepted: int = 0
    freqs: set = field(default_factory=set)
    directions: int = 0  # 1 = up, 2 = down, 3 = both with payload
    first_us: int | None = None
    last_us: int | None = None

    def observe(self, stamp):
        if stamp is None:
            return
        if self.first_us is None or stamp < self.first_us:
            self.first_us = stamp
        if self.last_us is None or stamp > self.last_us:
            self.last_us = stamp

    def record(self, stamp, freq, accepted, direction):
        self.observe(stamp)
        self.accepted += int(accepted)
        self.up += int(direction == 1)
        self.down += int(direction == 2)
        if freq:
            self.freqs.add(freq)

    def evidence(self):
        if self.accepted:
            return "Association OK"
        if self.up and self.down:
            return "Data both ways"
        return "Uplink only" if self.up else "Downlink only"


@dataclass
class StationLoad:
    """Summarize advertised station counts without storing individual beacons."""
    samples: int = 0
    minimum: int | None = None
    maximum: int | None = None
    latest_us: int | None = None
    latest: set = field(default_factory=set)
    ssids: set = field(default_factory=set)
    files: set = field(default_factory=set)

    def update_latest(self, stamp, counts):
        if stamp is None:
            return
        if self.latest_us is None or stamp > self.latest_us:
            self.latest_us = stamp
            self.latest = set(counts)
        elif stamp == self.latest_us:
            self.latest.update(counts)

    def record(self, count, stamp):
        self.samples += 1
        self.minimum = count if self.minimum is None else min(self.minimum, count)
        self.maximum = count if self.maximum is None else max(self.maximum, count)
        self.update_latest(stamp, (count,))

    def merge(self, ap_sample, ssid, source):
        self.samples += ap_sample.samples
        self.minimum = ap_sample.minimum if self.minimum is None else min(self.minimum, ap_sample.minimum)
        self.maximum = ap_sample.maximum if self.maximum is None else max(self.maximum, ap_sample.maximum)
        self.update_latest(ap_sample.latest_us, ap_sample.latest)
        self.ssids.add(ssid)
        self.files.add(source)


@dataclass
class AP:
    names: set = field(default_factory=set)
    hidden: bool = False
    primary: set = field(default_factory=set)
    freqs: set = field(default_factory=set)
    stations: dict = field(default_factory=lambda: defaultdict(Station))
    test_stations: dict = field(default_factory=lambda: defaultdict(Station))
    days: dict = field(default_factory=lambda: defaultdict(Station))
    load_by_day: dict = field(default_factory=lambda: defaultdict(StationLoad))
    protected: int = 0

    def title(self):
        if len(self.names) > 1:
            return "[ambiguous] " + " / ".join(sorted(map(text_value, self.names)))
        if self.names:
            return text_value(next(iter(self.names)))
        return "[hidden]" if self.hidden else "[unknown]"

    def observations(self):
        for addr, station in sorted(self.stations.items()):
            yield addr, "", station
        for (addr, reason), station in sorted(self.test_stations.items()):
            yield addr, reason, station

    def channels(self, sta=None):
        """Keep receiver tuning separate from advertised primary channels."""
        rx = {channel(f) for f in (self.freqs if sta is None else sta.freqs)} - {0}
        if self.primary:
            if sta is None:
                return series(self.primary), "AP"
            if len(self.primary) == 1:
                return series(self.primary), "AP" if rx <= self.primary else "AP (radio differs)"
            if rx and rx <= self.primary:
                return series(rx), "AP + radio"
            return "?", "AP channel changed"
        return (series(rx), "Radio only") if rx else ("?", "Unknown")


def search_name(value):
    """Match spelling variants without changing the stored SSID or grouping key."""
    return re.sub(r"[\s_-]+", " ", value.casefold()).strip()


@dataclass(frozen=True)
class Asset:
    name: str = ""
    floor: str = ""
    room: str = ""
    management: str = ""


def inventory_mac(value, where):
    value = value.strip()
    if not re.fullmatch(r"(?:[a-fA-F0-9]{2}[:-]){5}[a-fA-F0-9]{2}|(?:[a-fA-F0-9]{4}\.){2}[a-fA-F0-9]{4}|[a-fA-F0-9]{12}", value):
        raise ValueError(f"{where} has an invalid MAC address.")
    raw = bytes.fromhex(re.sub(r"[:.-]", "", value))
    if not unicast(raw):
        raise ValueError(f"{where} requires an individual, nonzero MAC address.")
    return mac(raw)


def read_inventory(path):
    assets = {}
    if not path:
        return assets
    with path.expanduser().open(encoding="utf-8-sig", newline="") as fp:
        header = fp.readline()
        fp.seek(0)
        sep = max((",", ";", "\t"), key=header.count)
        records = csv.DictReader(fp, delimiter=sep, skipinitialspace=True)
        if not records.fieldnames:
            raise ValueError("The AP inventory has no header.")
        records.fieldnames = [re.sub(r"[\s_-]+", "", s.casefold()) for s in records.fieldnames]
        if "bssid" not in records.fieldnames:
            raise ValueError("The inventory needs a BSSID column. Use ap_inventory.csv as a template.")
        for row in records:
            where = f"Inventory row {records.line_num}"
            if None in row:
                raise ValueError(f"{where} has extra columns. Quote any field containing the delimiter.")
            cells = {k: (v or "").strip() for k, v in row.items()}
            if not any(cells.values()):
                continue
            if any(len(x) > 256 or not x.isprintable() for x in cells.values()):
                raise ValueError(f"{where} contains a long field or control character.")
            key = inventory_mac(cells["bssid"], where)
            device = cells.get("managementmac") or cells.get("mgmtmac")
            asset = Asset(cells.get("name") or cells.get("apname", ""), cells.get("floor", ""),
                          cells.get("room", ""), inventory_mac(device, where) if device else "")
            if key in assets and assets[key] != asset:
                raise ValueError(f"Conflicting inventory entries for {key}.")
            assets[key] = asset
    return assets


def read_test_macs(path):
    if not path:
        return set()
    result = set()
    with path.expanduser().open(encoding="utf-8-sig") as fp:
        for i, line in enumerate(fp, 1):
            item = line.partition("#")[0].strip()
            if item:
                result.add(inventory_mac(item, f"Test address line {i}"))
    return result


def lldp_identity(data):
    """Read the LLDP name, MAC identifiers and system description."""
    pos, types, label, description, identities = 0, [], "", "", {}
    while pos + 2 <= len(data) and len(types) < 128:
        tag = u16(data, pos)
        typ, length = tag >> 9, tag & 511
        pos += 2
        if pos + length > len(data):
            return None
        value = data[pos:pos+length]
        pos += length
        if typ == 0:
            if not length and types[:3] == [1, 2, 3] and label and identities:
                return label, identities, description
            return None
        if typ in (1, 2, 3, 5, 6) and typ in types:
            return None
        if typ == 3 and (length != 2 or u16(value) == 0):
            return None
        if typ == 1 and value[:1] == b"\x04" and unicast(value[1:]):
            identities[value[1:]] = "LLDP Chassis ID"
        if typ == 2 and value[:1] == b"\x03" and unicast(value[1:]):
            identities[value[1:]] = "LLDP Port ID"
        if typ == 5:
            label = value.decode("utf-8", "replace").strip()
        elif typ == 6:
            description = value.decode("utf-8", "replace").strip()
        types.append(typ)
    return None


def device_description(data):
    """Read one complete captured, uncompressed UPnP description. Never fetch LOCATION."""
    status, _, _ = data.partition(b"\r\n")
    if not re.match(rb"^HTTP/1\.[01] 200\b", status):
        return None
    _, sep, body = data.partition(b"\r\n\r\n")
    if not sep or not 1 <= len(body) <= 65535 or b"<!" in body or b"\0" in body:
        return None
    if b"friendlyName" not in body or b"UDN" not in body:
        return None
    try:
        root = ET.fromstring(body.decode("utf-8"))
    except (LookupError, ValueError, ET.ParseError):
        return None
    if root.tag.rsplit("}", 1)[-1] != "root":
        return None
    devices = root.findall("{*}device")
    if len(devices) != 1:
        return None
    device = devices[0]
    udn = (device.findtext("{*}UDN") or "").strip().casefold()
    name = (device.findtext("{*}friendlyName") or "").strip()
    if udn.startswith("uuid:") and 5 < len(udn) <= 128 and name:
        return udn, name
    return None


class RecordedLabels:
    """Require a matching announced BSSID or an explicitly mapped management MAC."""

    def __init__(self, assets):
        self.sources = {bytes.fromhex((a.management or base).replace(":", ""))
                        for base, a in assets.items() if not a.name}
        self.labels = defaultdict(set)
        self.udns = set()
        self.descriptions = set()

    def observe_lldp(self, payload, source, bssid=None):
        info = lldp_identity(payload)
        if info is None:
            return
        name, identities, _ = info
        if source not in identities:
            return
        for address, origin in identities.items():
            if address == bssid or address in self.sources:
                self.labels[mac(address)].add((name, origin))

    def observe(self, frame):
        if len(frame) < 14 or not unicast(frame[6:12]):
            return
        src = frame[6:12]
        pos = 12
        for _ in range(4):
            if pos + 2 > len(frame):
                return
            if u16(frame, pos) not in (0x8100, 0x88A8, 0x9100):
                break
            pos += 4
        if pos + 2 > len(frame):
            return
        typ, payload = u16(frame, pos), frame[pos+2:]
        if typ <= 1500:
            payload = payload[:typ]
            if len(payload) < 8 or not payload.startswith(b"\xaa\xaa\x03\0\0\0"):
                return
            typ, payload = u16(payload, 6), payload[8:]
        if typ == 0x88CC:
            self.observe_lldp(payload, src)
        elif typ in (0x0800, 0x86DD) and src in self.sources:
            packet = datagram(1, frame[:12] + struct.pack("!H", typ) + payload)
            if not packet:
                return
            proto, sport, dport, data = packet
            if proto == 17 and 1900 in (sport, dport):
                if not data.startswith((b"NOTIFY * HTTP/1.", b"HTTP/1.1 200 ")):
                    return
                header = data[:8192].partition(b"\r\n\r\n")[0]
                match = re.search(rb"(?im)^USN:[ \t]*(uuid:[a-z0-9._-]{1,120})(?=::|[ \t\r]*$)", header)
                if match:
                    self.udns.add((src, match.group(1).decode("ascii").casefold()))
            elif proto == 6 and data.startswith(b"HTTP/"):
                result = device_description(data)
                if result:
                    self.descriptions.add((src, *result))

    def publish(self, known):
        for src, udn, name in self.descriptions:
            if (src, udn) in self.udns:
                self.labels[mac(src)].add((name, "SSDP + UPnP"))
        for source, items in self.labels.items():
            for name, origin in items:
                if 0 < len(name) <= 128 and name.isprintable() and "\ufffd" not in name:
                    known[source].add((name, origin))


def ap_label(asset, known, base):
    if asset.name:
        return asset.name, "Inventory"
    own = known.get(base, set())
    combined = own | known.get(asset.management, set())
    direct = {pair for pair in combined if pair[1] not in (INFERRED_AP_NAME, MBSSID_NAME_SOURCE)}
    advertised = {pair for pair in own if pair[1] == MBSSID_NAME_SOURCE}
    options = direct or advertised or own
    names = {name for name, _ in options}
    if len(names) == 1:
        return next(iter(names)), " / ".join(sorted({origin for _, origin in options}))
    return "", "Conflicting labels" if names else "Unspecified"


def parse_ssids(values, literals=()):
    """Accept separate CLI arguments, comma lists, and quoted names in the GUI."""
    result = []
    for value in values:
        # Spaces belong to a name except between fully quoted fields.
        pattern = r"""\s*(?:"((?:[^"]|"")*)"|'([^']*)'|([^,;\u060c\u061b\r\n]+))"""
        for m in re.finditer(pattern, value):
            quoted, single, plain = m.groups()
            name = (quoted.replace('""', '"') if quoted is not None
                    else single if single is not None else plain.strip())
            if name:
                result.append(name)
    result.extend(literals)
    if (values or literals) and (not result or any(not v for v in result)):
        raise ValueError("The SSID list was empty. Enter one or more names or omit --ssid.")
    return list(dict.fromkeys(result))


INFERRED_AP_NAME = "Inferred from LLDP and radio timing"
RADIO_TABLE = ("ap_radio_links.csv", "Related BSSIDs",
               "BSSID,AP name,Anchor BSSID,Channel,Frame type,Matching samples,Comparable samples,"
               "Max timing difference ms,File,Section,Interface")
MBSSID_NAME_SOURCE = "From Multiple BSSID advertisement"
MBSSID_TABLE = ("mbssid_profiles.csv", "Advertised Multiple BSSID profiles",
                "BSSID,SSID,Transmitting BSSID,Channel,Profile samples,Status,File,Section,Interface")
UNIFI_SHARED_RADIO_MODELS = re.compile(
    r"^(?:UAP-(?:nanoHD|IW-HD|FlexHD|BeaconHD)|UDM)(?:$|[,\s])", re.IGNORECASE)


def observed_profile_names(profiles, radio_anchors, recorded, assets, selected, source):
    """Resolve labels through an explicit profile from the same capture."""
    parents = defaultdict(set)
    for _, _, parent, child, _, _ in profiles:
        parents[child].add(parent)
    rows, names = [], defaultdict(set)
    for (section, iface, parent, child, primary, ssid), count in profiles.items():
        if child not in selected:
            continue
        mac_parent = mac(parent)
        mac_child = mac(child)
        status = "Advertised"
        if len(parents[child]) != 1:
            status = "Conflicting transmitters"
        else:
            asset = assets.get(mac_parent, Asset())
            parent_name, origin = ap_label(asset, recorded, mac_parent)
            if parent_name and origin == "Inventory":
                names[mac_child].add(parent_name)
            elif origin != "Conflicting labels":
                # LLDP may have been recorded while the parent SSID was outside
                # the user's filter. Require that it came from this interface.
                hints = {entry[0] for entry in radio_anchors.get((section, iface, parent), ())}
                if parent_name:
                    hints.add(parent_name)
                names[mac_child].update(hints)
        rows.append((mac_child, text_value(ssid) if ssid else "", mac_parent, primary or "",
                     count, status, source, section, iface))
    return rows, names


NEARBY_SAMPLE_US = 2_000_000
SIMILAR_TSF_OFFSET_US = 10_000


def direct_radio_lldp(frame, padded):
    """Read LLDP from the BSSID itself. The original source address must agree."""
    if len(frame) < 24 or (frame[0] & 0x4F) != 8 or frame[1] & 3 != 2:
        return None
    bssid = frame[10:16]
    if bssid != frame[16:22] or not unicast(bssid):
        return None
    if frame[0] & 128 and (len(frame) < 26 or frame[24] & 128):
        return None
    for payload in llc_payloads(frame, padded):
        if not payload.startswith(b"\xaa\xaa\x03\0\0\0\x88\xcc"):
            continue
        identity = lldp_identity(payload[8:])
        if identity is not None and bssid in identity[1]:
            return bssid, identity
    return None


@dataclass
class RadioTiming:
    """Keep capture/TSF pairs across the recording, with a bounded sample count."""

    bucket_us: int = 100_000
    samples: dict = field(default_factory=dict)

    def add(self, stamp, tsf):
        key = stamp // self.bucket_us
        sample = (stamp, tsf)
        self.samples[key] = min(sample, self.samples.get(key, sample))
        if len(self.samples) > 8192:
            self.bucket_us *= 2
            # At the coarser resolution, keep the earliest sample in each bucket.
            self.samples = {t // self.bucket_us: (t, tsf)
                            for t, tsf in sorted(self.samples.values(), reverse=True)}


def timing_agreement(anchor, candidate):
    """Compare capture-time minus TSF for nearby frames of the same subtype."""
    reference = sorted(anchor.samples.values())
    stamps = [time for time, _ in reference]
    compared = 0
    matches = {}
    for stamp, tsf in candidate.samples.values():
        idx = bisect_left(stamps, stamp)
        nearby = range(max(0, idx-1), min(len(reference), idx+1))
        if not nearby:
            continue
        nearest = min(nearby, key=lambda i: abs(stamp-stamps[i]))
        t0, tsf0 = reference[nearest]
        if abs(stamp-t0) > NEARBY_SAMPLE_US:
            continue
        compared += 1
        difference = abs((stamp-tsf) - (t0-tsf0))
        if difference <= SIMILAR_TSF_OFFSET_US:
            sample = difference, stamp, tsf
            matches[nearest] = min(sample, matches.get(nearest, sample))
    if len(matches) < 3 or len(matches) * 5 < compared * 4:
        return None
    first = min((stamp, tsf) for _, stamp, tsf in matches.values())
    last = max((stamp, tsf) for _, stamp, tsf in matches.values())
    elapsed = last[0] - first[0]
    # Require an advancing clock across repeated observations, not a few
    # identical timestamps or an isolated pair.
    if elapsed < 1_000_000 or abs(last[1] - first[1] - elapsed) > max(50_000, elapsed // 500):
        return None
    return len(matches), compared, max(d for d, _, _ in matches.values())


class RelatedBssids:
    """Correlate aliases from supported UniFi layouts within one capture interface."""

    def __init__(self, anchors, capture_tags):
        self.anchors = []
        self.interests = set()
        self.samples = defaultdict(RadioTiming)
        for (section, interface, bssid), identities in anchors.items():
            if len(identities) != 1:
                continue
            name, chassis, model_matches = next(iter(identities))
            if not model_matches or chassis is None or (chassis[0] | bssid[0]) & 2:
                continue
            # UniFi - BSSID to MAC Mapping (support article 115002536648).
            # On these models the 2.4 and 5 GHz base addresses follow the chassis MAC.
            delta = int.from_bytes(bssid, "big") - int.from_bytes(chassis, "big")
            if delta not in (1, 2):
                continue
            test_aps, test_stations = capture_tags.current_macs(section)
            tests = test_aps | test_stations
            if bssid in tests or chassis in tests:
                continue
            for index in range(1, 8):
                virtual = bytes((bssid[0] | 2, bssid[1], bssid[2],
                                 (bssid[3] & 0x8F) + index * 16, bssid[4], bssid[5]))
                if virtual in tests:
                    continue
                self.interests.add((section, interface, bssid))
                self.interests.add((section, interface, virtual))
                self.anchors.append((section, interface, bssid, virtual, name, delta))

    def observe(self, ad, frame, stamp, freq, section, interface):
        addr, _, primary, _ = ad
        if stamp is None or (section, interface, addr) not in self.interests:
            return
        radio_channel = channel(freq)
        if freq and (not radio_channel or freq >= 5925 or (primary and primary != radio_channel)):
            return
        primary = primary or radio_channel
        if not primary:
            return
        tsf = struct.unpack_from("<Q", frame, 24)[0]
        if tsf:
            self.samples[section, interface, addr, primary, frame[0]].add(stamp, tsf)

    def matches(self, selected):
        channels = defaultdict(set)
        for section, interface, addr, primary, subtype in self.samples:
            channels[section, interface, addr].add((primary, subtype))
        for section, interface, bssid, virtual, name, band in self.anchors:
            if virtual not in selected:
                continue
            overlap = channels[section, interface, bssid] & channels[section, interface, virtual]
            for primary, subtype in sorted(overlap):
                if (primary <= 14) != (band == 1):
                    continue
                root = self.samples[section, interface, bssid, primary, subtype]
                other = self.samples[section, interface, virtual, primary, subtype]
                agreement = timing_agreement(root, other)
                if agreement is None:
                    continue
                matched, compared, difference = agreement
                yield (mac(virtual), name, mac(bssid), primary,
                       "Beacon" if subtype == 0x80 else "Probe response", matched, compared,
                       f"{difference / 1000:.3f}", section, interface)


def select_aps(path, selected, exact_ssid=False, include_hidden=False, matches=None, announced=None,
               capture_tags=None, radio_anchors=None, mbssid_records=None):
    """Resolve each request independently, even when some requests do not match."""
    names, blank = defaultdict(set), set()
    profiles_seen = Counter()
    for link, packet, _ in packets(path, capture_tags, read_tags=True):
        if link not in WLAN:
            continue
        frame, freq, padded = wifi_frame(link, packet)
        profiles = []
        item = advertisement(frame, profiles)
        if profiles:
            section = capture_tags.section if capture_tags is not None else 0
            iface = capture_tags.interface if capture_tags is not None else 0
            for addr, ssid, primary, _ in profiles:
                profiles_seen[section, iface, item[0], addr, primary or channel(freq), ssid] += 1
        if item and item[1]:
            names[item[0]].add(item[1])
        elif item and item[1] == b"":
            blank.add(item[0])
        elif item is None and radio_anchors is not None and capture_tags is not None:
            result = direct_radio_lldp(frame, padded)
            if result is not None:
                addr, (name, identities, description) = result
                if 0 < len(name) <= 128 and name.isprintable() and "\ufffd" not in name:
                    chassis = next((a for a, role in identities.items() if role == "LLDP Chassis ID"), None)
                    documented = (identities[addr] == "LLDP Port ID"
                                  and UNIFI_SHARED_RADIO_MODELS.match(description) is not None)
                    key = capture_tags.section, capture_tags.interface, addr
                    radio_anchors[key].add((name, chassis, documented))

    for key, count in profiles_seen.items():
        section, _, parent, child, _, ssid = key
        if capture_tags is not None:
            test_aps, test_stations = capture_tags.current_macs(section)
            if test_aps.intersection((parent, child)) or test_stations.intersection((parent, child)):
                continue
        if ssid:
            names[child].add(ssid)
        else:
            blank.add(child)
        if mbssid_records is not None:
            mbssid_records[key] = count
        if announced is not None:
            announced.add(parent)

    if not selected:
        if announced is not None:
            announced.update(addr for addr, values in names.items() if len(values) == 1)
            announced.update(blank.difference(names))
        return None, []
    by_name, variations, conflicts = defaultdict(set), defaultdict(set), set()
    for addr, values in names.items():
        if len(values) == 1:
            by_name[next(iter(values))].add(addr)
        else:
            conflicts.update(values)
        if not exact_ssid:
            for value in values:
                try:
                    variations[search_name(value.decode("utf-8"))].add(value)
                except UnicodeDecodeError:
                    pass
    allowed, notes = set(), []
    for query in dict.fromkeys(selected):
        literal = query.encode("utf-8")
        label = text_value(literal)
        key = search_name(query)
        options = variations.get(key, set()) if key else set()
        match = None
        if literal in by_name or literal in conflicts:
            match, status = literal, "Exact"
        elif len(options) == 1:
            match, status = next(iter(options)), "Spelling variant"
            notes.append(f'Unique spelling match for "{label}" was "{text_value(match)}".')
        elif options:
            status = "Ambiguous"
            notes.append(f'Multiple SSID spellings match "{label}". Supply the exact name.')
        else:
            status = "Not found"
            notes.append(f'No matching SSID was recorded for "{label}".')
        targets = by_name.get(match, set())
        if match in conflicts:
            status = "Partial conflict" if targets else "Conflicting names"
            notes.append(f'Excluded BSSIDs advertising conflicting names for "{label}".')
        allowed.update(targets)
        if matches is not None:
            matches.append((label, status, text_value(match) if match else "", len(targets)))
    unnamed = blank.difference(names)
    if include_hidden:
        allowed.update(unnamed)
        if unnamed:
            notes.append("Unnamed networks are listed separately. They do not inherit a requested SSID.")
    elif unnamed:
        notes.append("The SSID filter excludes unnamed networks. Use --include-hidden to list them separately.")
    if announced is not None:
        announced.update(allowed)
    return allowed, notes


def read_wifi(b, freq, padded, aps, allowed, stamp=None, day=None,
              test_addresses=(frozenset(), frozenset()), related=None, capture_scope=(0, 0)):
    if len(b) < 24 or b[0] & 3:
        return
    profiles = []
    ad = advertisement(b, profiles)
    if ad:
        if related is not None and related.interests:
            related.observe(ad, b, stamp, freq, *capture_scope)
        test_aps, test_stations = test_addresses
        if ad[0] in test_aps or ad[0] in test_stations:
            profiles.clear()
        profiles = [profile for profile in profiles
                    if profile[0] not in test_aps and profile[0] not in test_stations]
        for addr, ssid, primary, station_count in (ad, *profiles):
            if allowed is not None and addr not in allowed:
                continue
            ap = aps[addr]
            if ssid:
                ap.names.add(ssid)
            elif ssid == b"":
                ap.hidden = True
            if primary:
                ap.primary.add(primary)
            if day is not None and station_count is not None:
                ap.load_by_day[day].record(station_count, stamp)
            if freq:
                ap.freqs.add(freq)
        return
    ds = b[1] & 3
    # Successful infrastructure association or reassociation response.
    accepted = (b[0] in (0x10, 0x30) and not ds and not b[1] & 0x40
                and len(b) >= 30 and b[10:16] == b[16:22] and le16(b, 26) == 0)
    if accepted:
        addr, sta = b[10:16], b[4:10]
    elif (b[0] & 0x4F) == 8 and ds in (1, 2):  # data-bearing, not Null, IBSS or WDS
        a1, a2 = b[4:10], b[10:16]
        addr, sta = (a1, a2) if ds == 1 else (a2, a1)
    else:
        return
    if not unicast(addr) or (allowed is not None and addr not in allowed):
        return
    ap = aps[addr]
    if freq:
        ap.freqs.add(freq)
    records = []
    if unicast(sta) and sta != addr:
        test_aps, test_stations = test_addresses
        reason = ""
        if sta in test_stations:
            reason = "Test station in hcxdumptool metadata"
        elif addr in test_aps:
            reason = "Test AP in hcxdumptool metadata"
        records.append(ap.test_stations[sta, reason] if reason else ap.stations[sta])
        if day is not None:
            records.append(ap.days[day, sta, reason])
        for record in records:
            record.record(stamp, freq, accepted, ds)
    if accepted:
        return
    if b[1] & 0x40:
        ap.protected += 1
        # A protected data frame can provide directional evidence even when
        # its content is opaque. Do not count frames cut off at the header.
        header = 24
        if b[0] & 128:
            header += 2 + (4 if b[1] & 128 else 0)
        if padded:
            header = (header + 3) & ~3
        if len(b) > header + 8:
            for record in records:
                record.directions |= ds
        return
    for payload in llc_payloads(b, padded):
        # Exclude setup-only exchanges from the two-way traffic count.
        if records and len(payload) >= 28 and payload.startswith(b"\xaa\xaa\x03"):
            kind = u16(payload, 6)
            if ((kind == 0x0800 and payload[8] >> 4 == 4)
                    or (kind == 0x86DD and len(payload) >= 48 and payload[8] >> 4 == 6)
                    or (kind == 0x0806 and len(payload) >= 36)):
                for record in records:
                    record.directions |= ds
        yield addr, payload


def analyze(path, ssids, extra, minlen, *, exact_ssid=False, include_hidden=False,
            matches=None, labels=None, selection=None, capture_tags=None, day_utc=None, related=None):
    if selection is None:
        selection = select_aps(path, ssids, exact_ssid, include_hidden, matches) if ssids else (None, [])
    allowed, notes = selection
    aps, counts, links = defaultdict(AP), Counter(), Counter()
    regex = re.compile(rb"[ -~]{%d,}" % minlen)
    extra_count = 0
    section = None
    test_addresses = (frozenset(), frozenset())
    last_second, day = None, None
    for link, packet, stamp in packets(path, capture_tags):
        links[link] += 1
        if capture_tags is not None and capture_tags.section != section:
            section = capture_tags.section
            test_addresses = capture_tags.current_macs(section)
        if link == 1 and labels and labels.sources:
            labels.observe(packet)
        if link in WLAN:
            frame, freq, padded = wifi_frame(link, packet)
            if day_utc is not None:
                second = stamp // 1_000_000 if stamp is not None else None
                if day is None or second != last_second:
                    instant = capture_datetime(stamp, day_utc)
                    day = instant.date().isoformat() if instant is not None else UNDATED
                    last_second = second
            capture_scope = (capture_tags.section, capture_tags.interface) if capture_tags is not None else (0, 0)
            parts = read_wifi(frame, freq, padded, aps, allowed, stamp, day, test_addresses, related, capture_scope)
        elif allowed is None and link in LINKS:
            parts = ((b"", packet),)
        else:
            continue
        for addr, payload in parts:
            if (addr and labels and (frame[1] & 3) == 2
                    and not (frame[0] & 128 and frame[24] & 128)
                    and payload.startswith(b"\xaa\xaa\x03\0\0\0")):
                source = frame[16:22]
                if payload[6:8] == b"\x88\xcc":
                    labels.observe_lldp(payload[8:], source, addr)
                elif source in labels.sources:
                    labels.observe(frame[4:10] + source + payload[6:])
            result = datagram(link, payload)
            if result is None:
                continue
            proto, src, dst, buf = result
            if dst in PORTS and (proto == 17 or dst in (53, 5355)):
                for msg in messages(proto, buf):
                    for question in questions(msg, PORTS[dst]):
                        counts[(addr, *question)] += 1
            elif extra is not None and src not in PORTS:
                # Best-effort plain text only. Skip typical TLS/QUIC endpoints.
                if src in (443, 853, 993, 995, 465, 636) or dst in (443, 853, 993, 995, 465, 636):
                    continue
                for m in regex.finditer(buf):
                    value = m.group().strip()
                    if len(value) >= minlen:
                        extra(addr, value)
                        extra_count += 1
    if not links:
        notes.append("The capture contains no packets.")
    elif not WLAN.intersection(links):
        notes.append("No supported Wi-Fi frames found. Ethernet frames alone do not identify the BSSID or channel.")
    if ssids and (set(links) - WLAN):
        notes.append("The SSID filter is active. Run without it to include requests without a BSSID.")
    if set(links) - LINKS:
        notes.append("Unsupported link types skipped - " + series(set(links) - LINKS))
    if any(ap.protected for ap in aps.values()):
        notes.append("Only the headers of protected frames were analyzed. Their encrypted payloads were skipped.")
    if not counts:
        notes.append("No readable name requests matched the current selection.")
    return aps, counts, sum(links.values()), notes, extra_count


TWOWAY, REVIEW, TEST = "Two-way", "Review", "Known test"
GROUPS = (TWOWAY, REVIEW, TEST)
CLIENT_GROUP = 12
GROUP_CSV = {"two_way_clients.csv": TWOWAY, "review_clients.csv": REVIEW, "test_clients.csv": TEST}


def classify(station, known_test, test_reason=""):
    if test_reason:
        return TEST, test_reason
    if known_test:
        return TEST, "In the supplied test MAC list"
    if station.directions == 3:
        return TWOWAY, "Payload observed in both directions"
    if not station.up and not station.down:
        return REVIEW, "Association response only"
    if not station.directions:
        return REVIEW, "No qualifying payload"
    return REVIEW, "Payload observed in only one direction"


def make_rows(aps, counts, utc=False, test_macs=frozenset()):
    arows, crows, qrows = [], [], []
    for addr in sorted(aps, key=lambda a: (aps[a].title(), a)):
        ap = aps[addr]
        title, base = ap.title(), mac(addr)
        observed = Bucket()
        for sta, test_reason, s in ap.observations():
            client = mac(sta)
            group, reason = classify(s, client in test_macs, test_reason)
            observed.add(base, client, group)
            crows.append((title, base, client, *ap.channels(s), series(s.freqs),
                          s.evidence(), display_time(s.first_us, utc), display_time(s.last_us, utc),
                          s.up, s.down, s.accepted, group, reason))
        two, review, test, total = observed.totals()
        arows.append((title, base, *ap.channels(), series(ap.freqs), total, ap.protected,
                      "Yes" if ap.hidden else ("No" if ap.names else "Unknown"), two, review, test))
    for (addr, proto, action, kind, name), n in counts.most_common():
        qrows.append((proto, name, kind, action, n, aps[addr].title() if addr else "", mac(addr)))
    return arows, crows, qrows


TABLES = (
    ("access_points.csv", "Access points by capture",
     "SSID,BSSID,Channel,Channel source,Radio MHz,Observed,Protected frames,Blank SSID seen,Two-way,Review,Known test"),
    ("clients.csv", "Client observations",
     "SSID,BSSID,Client MAC,Channel,Channel source,Radio MHz,Evidence,First seen,Last seen,Up,Down,Assoc OK,Group,Reason"),
    ("queries.csv", "Name requests",
     "Protocol,Name,Type,Action,Count,SSID,BSSID"),
)


@dataclass
class Bucket:
    """Distinct MACs per scope. Do not combine opposing one-way observations."""
    aps: set = field(default_factory=set)
    groups: dict = field(default_factory=lambda: {k: set() for k in GROUPS})

    def add(self, bssid, client="", group=""):
        self.aps.add(bssid)
        if client:
            self.groups[group].add(client)

    def totals(self):
        two = self.groups[TWOWAY]
        review = self.groups[REVIEW] - two
        tests = self.groups[TEST] - two - review
        return len(two), len(review), len(tests), len(two) + len(review) + len(tests)


def summaries(rows, assets, learned):
    """Aggregate AP counts. Only operator-supplied assignments define rooms and floors."""
    networks = defaultdict(set)
    for row in rows[0]:
        networks[row[1]].add(row[0])
    bases = sorted(networks)
    location, buckets, scopes, labels = defaultdict(Bucket), {}, {}, {}
    for base in bases:
        asset = assets.get(base, Asset())
        labels[base] = ap_label(asset, learned, base)
        buckets[base] = Bucket()
        keys = [("All", "", "")]
        if asset.floor:
            keys.append(("Floor", asset.floor, ""))
        if asset.room:
            keys.append(("Room", asset.floor, asset.room))
        if not asset.floor and not asset.room:
            keys.append(("Unassigned", "", ""))
        scopes[base] = [location[k] for k in keys] + [buckets[base]]
        for bucket in scopes[base]:
            bucket.add(base)
    for row in rows[1]:
        for bucket in scopes[row[1]]:
            bucket.add(row[1], row[2], row[CLIENT_GROUP])

    ap_rows = []
    for base in bases:
        asset = assets.get(base, Asset())
        ap_rows.append((base, *labels[base], asset.floor, asset.room, *buckets[base].totals(),
                        " / ".join(sorted(networks[base]))))
    def sort_key(key):
        level, floor, room = key
        return (level == "Unassigned", level != "All", floor.casefold(), level, room.casefold())
    loc_rows = [(*key, len(location[key].aps), *location[key].totals()) for key in sorted(location, key=sort_key)]
    return labels, ap_rows, loc_rows


DAILY_TABLE = ("clients_by_date.csv", "Clients by date",
               "Date,Client MAC,SSID,BSSID,AP name,Floor,Room,Group,Reason,First seen,Last seen,Channel,Capture files,AP name source")
CHANGES_TABLE = ("bssid_changes.csv", "BSSID differences between observed dates",
                 "Client MAC,Previous date,Previous BSSIDs,Date,BSSIDs,New on date,Previous date only")
TEST_ADDRESSES_TABLE = ("capture_test_addresses.csv", "Test addresses in capture metadata",
                        "File,Section,Role,MAC,Metadata source")
BSS_LOAD_TABLE = ("bss_load.csv", "Station counts advertised by access points",
                  "Date,BSSID,AP name,SSID,Latest,Minimum,Maximum,Latest sample,Samples,Capture files,AP name source")
UNDATED = "Undated"


def add_ap_load(loads, aps, source):
    for addr, ap in aps.items():
        for day, sample in ap.load_by_day.items():
            loads[day, mac(addr)].merge(sample, ap.title(), source)


def ap_load_rows(loads, labels, utc):
    rows = []
    for (day, base), load in sorted(loads.items()):
        rows.append((day, base, labels[base][0], " / ".join(sorted(load.ssids)),
                     series(load.latest, "N/A"), load.minimum, load.maximum,
                     display_time(load.latest_us, utc), load.samples, " | ".join(sorted(load.files)), labels[base][1]))
    return rows


@dataclass
class DailyObservation:
    ssids: set = field(default_factory=set)
    channels: set = field(default_factory=set)
    files: set = field(default_factory=set)
    reasons: set = field(default_factory=set)
    group: str = REVIEW
    first_us: int | None = None
    last_us: int | None = None
    has_link_evidence: bool = False

    def add(self, source, ap, observation, group, reason):
        self.ssids.add(ap.title())
        self.channels.add(ap.channels(observation)[0])
        self.files.add(source)
        if not self.reasons or (group == TWOWAY and self.group != TWOWAY):
            self.group = group
            self.reasons.clear()
        if group == self.group:
            self.reasons.add(reason)
        if observation.first_us is not None:
            if self.first_us is None or observation.first_us < self.first_us:
                self.first_us = observation.first_us
            if self.last_us is None or observation.last_us > self.last_us:
                self.last_us = observation.last_us
        self.has_link_evidence |= bool(observation.directions or observation.accepted)


def add_daily(timeline, aps, source, manual_tests):
    for addr, ap in aps.items():
        base = mac(addr)
        for (day, raw_client, test_reason), observation in ap.days.items():
            client = mac(raw_client)
            group, reason = classify(observation, client in manual_tests, test_reason)
            timeline[day, base, client, group == TEST].add(source, ap, observation, group, reason)


def daily_tables(timeline, labels, assets, utc):
    rows, changes = [], []
    by_client = defaultdict(lambda: defaultdict(set))
    days = {key[0] for key in timeline}
    for (day, base, client, _), item in sorted(timeline.items()):
        asset = assets.get(base, Asset())
        rows.append((day, client, " / ".join(sorted(item.ssids)), base, labels[base][0],
                     asset.floor, asset.room, item.group, " / ".join(sorted(item.reasons)),
                     display_time(item.first_us, utc), display_time(item.last_us, utc),
                     series(item.channels - {"?"}), " | ".join(sorted(item.files)), labels[base][1]))
        if day != UNDATED and item.has_link_evidence and item.group != TEST:
            by_client[client][day].add(base)

    def named(values):
        return " / ".join(ap_display(v, labels) for v in sorted(values))

    cross_date_clients = set()
    for client, observations in sorted(by_client.items()):
        if len(observations) < 2 or len(set.union(*observations.values())) < 2:
            continue
        cross_date_clients.add(client)
        ordered = sorted(observations.items())
        for (before, previous), (day, current) in zip(ordered, ordered[1:]):
            if previous == current:
                continue
            changes.append((client, before, named(previous), day, named(current),
                            series(current - previous, "-"), series(previous - current, "-")))
    return rows, changes, cross_date_clients, days


def report_date(value):
    try:
        if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
            raise ValueError
        return date.fromisoformat(value).isoformat()
    except ValueError as exc:
        raise argparse.ArgumentTypeError("Use a calendar date in YYYY-MM-DD format.") from exc


def starter_files(out, labels, assets, tests):
    # Keep manual assignments distinct from names reported by network devices.
    records = []
    for base in sorted(set(labels).union(assets)):
        a = assets.get(base, Asset())
        name, origin = labels.get(base, ("", "Unspecified"))
        records.append((base, a.name, a.floor, a.room, a.management,
                        name if not a.name else "", origin))
    save_tables(out, [("ap_inventory.csv", "",
                       "BSSID,Name,Floor,Room,Management MAC,Recorded name,Name source", records)])
    with (out / "test_macs.txt").open("x", encoding="utf-8") as f:
        f.write("# One known test MAC per line. Lines starting with # are ignored.\n"
                "# Example only: 02:00:00:00:00:01\n")
        for value in sorted(tests):
            f.write(value + "\n")


def safe_cell(v):
    # Prevent untrusted network names from becoming spreadsheet formulas.
    if isinstance(v, str) and v.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + v
    return v


@dataclass
class StringGroup:
    label: str
    filename: str
    names: set = field(default_factory=set)
    extra_count: int = 0


class StringGroups:
    """Stage text by capture and address until all SSID announcements are known."""

    def __init__(self, spool):
        self.spool = spool
        self.groups = {}
        self.sections = []

    def add(self, addr, value):
        # The extra payload pattern matches printable ASCII only.
        self.spool.write(addr.hex().encode("ascii") + b"\t" + value + b"\n")

    def rollback(self):
        # Discard partial data from a damaged file.
        self.spool.seek(self.sections[-1][0] if self.sections else 0)
        self.spool.truncate()

    def group(self, addr, ap):
        if ap is not None and len(ap.names) == 1:
            raw = next(iter(ap.names))
            key = ("ssid", raw)  # match exact bytes, independent of display and filename
            label = text_value(raw)
        elif addr:
            key = ("unknown", addr)
            label = "Unknown_" + addr.hex()
        else:
            key, label = ("no_wifi", b""), "No_WiFi"
        if key not in self.groups:
            # Numeric prefix also separates case-only differences and Windows device names.
            slug = re.sub(r"[^\w .-]", "_", label).strip(" .")[:60] or "SSID"
            filename = f"{len(self.groups) + 1:03d}_{slug}.txt"
            self.groups[key] = StringGroup(label, filename)
        return self.groups[key]

    def commit(self, aps, counts):
        mapping = {}
        for addr, ap in aps.items():
            group = self.group(addr, ap)
            mapping[addr.hex().encode("ascii")] = group
            group.names.update(text_value(n) for n in ap.names)
        for (addr, _, _, _, name) in counts:
            group = mapping[addr.hex().encode("ascii")] if addr else self.group(b"", None)
            group.names.add(name)
        self.sections.append((self.spool.tell(), mapping))

    def export(self, out):
        folder = out / "strings_by_ssid"
        folder.mkdir()
        # One file at a time for names, then a small bounded cache for payload text.
        def write_names(f, names):
            for name in sorted(names):
                f.write(name.encode("utf-8") + b"\n")

        with (out / "strings.txt").open("xb") as combined:
            write_names(combined, {s for g in self.groups.values() for s in g.names})
            for g in self.groups.values():
                with (folder / g.filename).open("xb") as f:
                    write_names(f, g.names)
            self.spool.seek(0)
            handles = {}
            try:
                for end, mapping in self.sections:
                    while self.spool.tell() < end:
                        key, line = self.spool.readline().split(b"\t", 1)
                        group = mapping[key] if key else self.group(b"", None)
                        if group.filename not in handles:
                            if len(handles) >= 24:
                                handles.pop(next(iter(handles))).close()
                            handles[group.filename] = (folder / group.filename).open("ab")
                        handles[group.filename].write(line)
                        group.extra_count += 1
                        combined.write(line)
            finally:
                for f in handles.values():
                    f.close()


def save_tables(out, tables):
    for filename, _, fields, data in tables:
        with (out / filename).open("x", encoding="utf-8-sig", newline="") as fp:
            writer = csv.writer(fp)
            writer.writerow(fields.split(","))
            writer.writerows([safe_cell(v) for v in r] for r in data)


def esc(value):
    return html.escape(str(value), quote=True)


def ap_display(base, labels):
    name, source = labels.get(base, ("", ""))
    suffix = " [inferred]" if source == INFERRED_AP_NAME else ""
    return f"{base} ({name}{suffix})" if name else base


def report_json(value):
    return json.dumps(value, ensure_ascii=True, separators=(",", ":")).replace("<", "\\u003c")


REPORT_JS = r"""(() => {
    const data = JSON.parse(document.getElementById("daily-data").textContent);
    const crossDate = new Set(data.crossDate);
    const picker = document.getElementById("client-date");
    const client = document.getElementById("client-search");
    const ap = document.getElementById("ap-search");
    const cross = document.getElementById("client-cross-date");
    const body = document.getElementById("date-rows");
    const count = document.getElementById("date-count");
    const previous = document.getElementById("date-prev");
    const next = document.getElementById("date-next");
    const pageSize = 100;
    let page = 0;
    let visible = [];

    function normalizeMac(value) {
        return value.replace(/[:.\-\s]/g, "").toUpperCase();
    }

    function render() {
        const first = page * pageSize;
        const fragment = document.createDocumentFragment();
        for (const row of visible.slice(first, first + pageSize)) {
            const [day, mac, ssid, bssid, name, floor, room, group, reason,
                start, end, channel, files, source] = row;
            const tr = document.createElement("tr");
            const place = [floor && "Floor " + floor, room && "Room " + room].filter(Boolean).join(" / ");
            const inferred = source && source.startsWith("Inferred");
            const apLabel = name ? bssid + " (" + name + (inferred ? " [inferred]" : "") + ")" : bssid;
            const values = [day, mac, ssid, apLabel,
                channel, place, group, start, end];
            for (const [index, value] of values.entries()) {
                const cell = tr.insertCell();
                const text = document.createElement("bdi");
                text.textContent = value || "-";
                cell.append(text);
                if (index === 3 && source) cell.title = source;
                if (index === 6) {
                    cell.dataset.tone = group === "Two-way" ? "good" : "warn";
                    cell.title = reason;
                }
            }
            tr.title = files;
            fragment.append(tr);
        }
        body.replaceChildren(fragment);
        const total = visible.length;
        const unique = new Set(visible.map(row => row[1])).size;
        if (total) {
            const end = Math.min(first + pageSize, total);
            count.textContent = "Rows " + (first + 1).toLocaleString() + " to " + end.toLocaleString()
                + " of " + total.toLocaleString() + " \u2022 " + unique.toLocaleString() + " unique client MACs";
        } else {
            count.textContent = "No observations match the selected filters.";
        }
        previous.disabled = page === 0;
        next.disabled = first + pageSize >= total;
    }

    function apply() {
        const station = normalizeMac(client.value);
        const access = ap.value.trim().toLowerCase();
        const accessMac = normalizeMac(access);
        const possibleMac = /^[0-9A-F]{1,12}$/.test(accessMac);
        visible = data.rows.filter(row =>
            (!picker.value || row[0] === picker.value)
            && (!station || normalizeMac(row[1]).includes(station))
            && (!access || row[2].toLowerCase().includes(access) || row[4].toLowerCase().includes(access)
                || row[3].toLowerCase().includes(access) || (possibleMac && normalizeMac(row[3]).includes(accessMac)))
            && (!cross.checked || (crossDate.has(row[1]) && row[7] !== "Known test")));
        page = 0;
        render();
    }

    picker.addEventListener("change", apply);
    client.addEventListener("input", apply);
    ap.addEventListener("input", apply);
    cross.addEventListener("change", apply);
    previous.addEventListener("click", () => { if (!previous.disabled) { page -= 1; render(); } });
    next.addEventListener("click", () => { if (!next.disabled) { page += 1; render(); } });
    document.addEventListener("click", event => {
        const link = event.target.closest("[data-history-mac]");
        if (!link) return;
        picker.value = "";
        ap.value = "";
        cross.checked = false;
        client.value = link.dataset.historyMac;
        apply();
    });
    apply();

    function matchingCell(value, term) {
        if (value.toLowerCase().includes(term.text)) return true;
        if (!term.mac) return false;
        const addresses = value.match(/(?:[0-9a-f]{2}:){5}[0-9a-f]{2}/gi) || [];
        return addresses.some(address => normalizeMac(address) === term.mac);
    }

    for (const section of document.querySelectorAll("[data-report-table]")) {
        const filename = section.dataset.reportTable;
        const rows = JSON.parse(section.querySelector("script[type='application/json']").textContent);
        const columns = Array.from(section.querySelectorAll("th"), cell => cell.textContent);
        const search = section.querySelector("input[type='search']");
        const select = section.querySelector("select");
        const scroll = section.querySelector(".scroll");
        const tbody = section.querySelector("tbody");
        const status = section.querySelector("[role='status']");
        const prev = section.querySelector(".page-prev");
        const nextPage = section.querySelector(".page-next");
        let matches = rows;
        let currentPage = 0;

        function renderTable() {
            const start = currentPage * pageSize;
            const end = Math.min(start + pageSize, matches.length);
            const fragment = document.createDocumentFragment();
            for (const row of matches.slice(start, end)) {
                const tr = document.createElement("tr");
                if (filename === "locations.csv" && row[0] === "All") {
                    tr.classList.add("total");
                }
                for (const [index, value] of row.entries()) {
                    const td = tr.insertCell();
                    const label = columns[index];
                    const text = document.createElement("bdi");
                    if (label === "Group" || label === "Status") {
                        td.dataset.tone = ["Exact", "OK", "Advertised", "Two-way"].includes(value) ? "good" : "warn";
                    }
                    if (filename === "bssid_changes.csv" && label === "Client MAC") {
                        const link = document.createElement("a");
                        link.href = "#client-timeline";
                        link.dataset.historyMac = value;
                        link.textContent = value;
                        text.append(link);
                    } else {
                        text.textContent = value;
                    }
                    td.append(text);
                }
                fragment.append(tr);
            }
            tbody.replaceChildren(fragment);
            scroll.scrollTop = 0;
            status.textContent = matches.length
                ? "Rows " + (start + 1).toLocaleString() + " to " + end.toLocaleString()
                    + " of " + matches.length.toLocaleString()
                    + (matches.length < rows.length ? " (" + rows.length.toLocaleString() + " total)" : "")
                : rows.length ? "No rows match the filter." : "No records in this table.";
            prev.disabled = currentPage === 0;
            nextPage.disabled = end >= matches.length;
        }

        function filterRows() {
            const column = select.value === "" ? -1 : Number(select.value);
            const terms = search.value.trim().toLowerCase().split(/\s+/).filter(Boolean).map(value => {
                const address = normalizeMac(value);
                return {text: value, mac: /^[0-9A-F]{12}$/.test(address) ? address : ""};
            });
            matches = terms.length ? rows.filter(row => terms.every(term => column < 0
                ? row.some(value => matchingCell(value, term)) : matchingCell(row[column], term))) : rows;
            currentPage = 0;
            renderTable();
        }

        search.addEventListener("input", filterRows);
        select.addEventListener("change", filterRows);
        prev.addEventListener("click", () => { if (!prev.disabled) { currentPage -= 1; renderTable(); } });
        nextPage.addEventListener("click", () => { if (!nextPage.disabled) { currentPage += 1; renderTable(); } });
        section.querySelector(".date-tools").hidden = false;
        section.querySelector(".date-nav").hidden = false;
        filterRows();
    }
})();"""


def timeline_section(rows, cross_date, days, initial, utc):
    menu = ['<option value="">All dates</option>']
    for value in sorted(set(days).union({initial} if initial else set())):
        selected = ' selected' if value == initial else ''
        menu.append(f'<option value="{esc(value)}"{selected}>{esc(value)}</option>')
    time_label = "UTC" if utc else "the computer's local time zone"
    payload = report_json({"rows": rows, "crossDate": sorted(cross_date)})
    return f"""
<section id="client-timeline">
<h2>Clients by date<a href="{DAILY_TABLE[0]}" download>CSV &darr;</a></h2>
<p class="guide">Dates use {time_label}. Choose a day or search for a client MAC to see its recorded access points.</p>
<div class="date-tools">
<label for="client-date">Date<select id="client-date">{"".join(menu)}</select></label>
<label for="client-search">Client MAC<input id="client-search" type="search" autocomplete="off"></label>
<label for="ap-search">SSID, AP name or BSSID<input id="ap-search" type="search" autocomplete="off"></label>
<label class="date-check"><input id="client-cross-date" type="checkbox"> Multiple dates and BSSIDs</label>
</div>
<p id="date-count" role="status"></p>
<noscript><p>Open the CSV to review all dated observations in a spreadsheet.</p></noscript>
<div class="scroll"><table>
<thead><tr><th>Date</th><th>Client MAC</th><th>SSID</th><th>BSSID (AP name)</th><th>Channel</th>
<th>AP location</th><th>Group</th><th>First seen</th><th>Last seen</th></tr></thead>
<tbody id="date-rows"></tbody></table></div>
<div class="date-nav"><button type="button" id="date-prev">Previous page</button>
<button type="button" id="date-next">Next page</button></div>
<script id="daily-data" type="application/json">{payload}</script>
</section>
"""


def table_section(filename, label, columns, rows, details):
    heads = "".join(f"<th>{esc(column)}</th>" for column in columns)
    options = "".join(f'<option value="{i}">{esc(column)}</option>' for i, column in enumerate(columns))
    preview = "".join("<tr>" + "".join(f"<td><bdi>{esc(cell)}</bdi></td>" for cell in row) + "</tr>"
                      for row in rows[:100])
    return f"""
<section data-report-table="{filename}">
<h2>{label} <small>{len(rows):,}</small><a href="{filename}" download>CSV &darr;</a></h2>
{details}
<div class="date-tools" hidden>
<label>Filter rows<input type="search" autocomplete="off"></label>
<label>Column<select><option value="">All columns</option>{options}</select></label>
</div>
<p class="table-count" role="status"></p>
<noscript><p>Download the CSV to review all rows.</p></noscript>
<div class="scroll"><table dir="ltr"><thead><tr>{heads}</tr></thead><tbody>{preview}</tbody></table></div>
<div class="date-nav" hidden><button type="button" class="page-prev">Previous page</button>
<button type="button" class="page-next">Next page</button></div>
<script type="application/json">{report_json(rows)}</script>
</section>
"""


def report_html(title, ssids, tables, frames, notes, groups, minlen, labels, location_rows, date_view):
    two, review, test, total = location_rows[0][-4:] if location_rows else (0, 0, 0, 0)
    totals = (("Unique MACs observed", total), ("Two-way traffic", two),
              ("For review", review), ("Known test addresses", test))
    summary = f"{len(labels):,} BSSIDs &nbsp; &middot; &nbsp; {frames:,} frames"
    scope = ", ".join(esc(s) for s in ssids) if ssids else "All networks"
    cards = "".join(f"<div><strong>{n:,}</strong>{label}</div>" for label, n in totals)
    alerts = "".join(f"<li>{esc(note)}</li>" for note in notes)
    info = "Select a network to download its strings. Each file combines all captures that share the same SSID."
    if minlen is not None:
        info += f" Includes printable ASCII strings of at least {minlen} characters from TCP and UDP payloads."
    else:
        info += " Run with <bdi>--strings</bdi> to include other printable text from TCP and UDP payloads."
    links = []
    for key, g in sorted(groups.items(), key=lambda item: item[1].label.casefold()):
        label = g.label
        if key[0] == "no_wifi":
            label = "Traffic without Wi-Fi metadata"
        elif key[0] == "unknown":
            label = "Unknown SSID - " + mac(key[1])
        links.append(f'<a href="strings_by_ssid/{quote(g.filename)}" download>'
                     f'<bdi>{esc(label)}</bdi> <small>({len(g.names)+g.extra_count:,})</small></a>')
    downloads = "".join(links) or "No strings found."
    sections = []
    order = [DAILY_TABLE[0], BSS_LOAD_TABLE[0], CHANGES_TABLE[0], "ssid_matches.csv", "locations.csv", "ap_totals.csv",
             RADIO_TABLE[0], MBSSID_TABLE[0], "access_points.csv", "clients.csv", TEST_ADDRESSES_TABLE[0], "queries.csv", "files.csv"]
    annotated_bssids = {"ap_totals.csv", "access_points.csv", "clients.csv",
                        BSS_LOAD_TABLE[0], RADIO_TABLE[0], MBSSID_TABLE[0]}
    guides = {
        RADIO_TABLE[0]: "These UniFi relationships use a direct LLDP identity, the model's BSSID layout and repeated TSF agreement on the same captured channel and interface.",
        MBSSID_TABLE[0]: "The transmitting BSSID advertised these profiles directly. A profile can have its own SSID, clients and station count.",
        BSS_LOAD_TABLE[0]: "Latest, Minimum and Maximum come from BSS Load station counts reported in beacons or probe responses. Each row represents one BSSID and calendar date. The client tables count observed MAC addresses.",
        CHANGES_TABLE[0]: "Compares BSSIDs with data activity or successful association responses for the same MAC across successive recorded dates. Select a MAC to see its history. Gaps between captures leave the transition time unknown.",
        TEST_ADDRESSES_TABLE[0]: "Addresses recorded by hcxdumptool for that PCAPNG section. Entries can also appear here when the corresponding frames were outside the selected SSIDs.",
        "locations.csv": "Rooms and floors refer to AP installations. Each MAC counts once per row across all selected files and SSIDs. Two-way observations take priority over review. The Known test total includes MACs with only test observations in that scope. A roaming client may appear in several rooms, so use the floor total instead of adding room totals.",
        "ap_totals.csv": "Each BSSID has its own total. A device with several radios may use more than one BSSID.",
        "clients.csv": "Two-way means payloads were observed in both directions on the same BSSID in one file. Review includes one-way, association-only and setup-only observations. Known test comes from your list or matching metadata in the same capture section. A private MAC alone never triggers exclusion.",
    }
    for filename, label, fields, data in sorted(tables, key=lambda table: order.index(table[0])):
        if filename == DAILY_TABLE[0]:
            sections.append(timeline_section(*date_view))
            continue
        columns = fields.split(",")
        if filename in ("ap_totals.csv", BSS_LOAD_TABLE[0], RADIO_TABLE[0]):
            # The HTML combines these fields. The CSV keeps both columns for sorting.
            columns[columns.index("BSSID")] = "BSSID (AP name)"
        visible = [i for i, col in enumerate(columns) if col != "AP name"]
        if filename == "clients.csv":
            leading = ["SSID", "BSSID", "Client MAC", "Group", "Reason", "Channel"]
            visible.sort(key=lambda i: leading.index(columns[i]) if columns[i] in leading else len(leading))
        rows = []
        for row in data:
            cells = []
            for i in visible:
                v, col = row[i], columns[i]
                if col in ("BSSID", "BSSID (AP name)") and filename in annotated_bssids:
                    v = ap_display(v, labels)
                cells.append(str(v))
            rows.append(cells)
        details = f'<p class="guide">{guides[filename]}</p>' if filename in guides else ""
        if filename == "clients.csv":
            details += '<div class="downloads">' + "".join(
                f'<a href="{file}" download>{group} CSV</a>' for file, group in GROUP_CSV.items()) + "</div>"
        sections.append(table_section(filename, label, [columns[i] for i in visible], rows, details))
    script_hash = base64.b64encode(hashlib.sha256(REPORT_JS.encode("utf-8")).digest()).decode("ascii")
    return """<!doctype html>
<html lang="en" dir="ltr"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'sha256-""" + script_hash + """'; style-src 'unsafe-inline'; base-uri 'none'">
<title>Network capture report</title>
<style>
*{box-sizing:border-box}body{max-width:1320px;margin:auto;background:#f3f6f8;color:#142d40;
font:15px/1.6 Arial,sans-serif;padding:24px}h1,h2,p{margin:0}h1{font-size:25px}
header{border-top:5px solid #0e817b;padding:15px 0}header p{color:#4d6271;overflow-wrap:anywhere}
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:10px}.stats div{padding:10px 18px;
background:#113449;color:#cde4e6;border-radius:10px}strong{display:block;color:white;font:600 26px/1.4 Arial}
section{margin-top:20px;background:white;border:1px solid #dfe7ea;border-radius:12px;overflow:hidden}
h2{font-size:17px;padding:12px 18px}h2 a{margin-left:auto}
h2{display:flex;align-items:center;gap:6px;flex-wrap:wrap}
.overview{margin:12px 0 0;color:#435c69;font-size:14px}
tr.total{font-weight:bold;background:#e2f5ef}td[data-tone]{font-weight:bold}
td[data-tone=good]{color:#02635d}td[data-tone=warn]{color:#89520f}
section .guide{font-size:14px;color:#435c69}code{color:#14374c}
.stats div:nth-child(2){background:#05635c}
.stats div:nth-child(3){background:#785023}.stats div:nth-child(4){background:#475969}
strong{font-variant-numeric:tabular-nums}small{margin-left:5px;color:#577085}
a{color:#006d68;text-decoration:underline;text-underline-offset:3px}h2 a{font:600 14px/2 Arial}
.scroll{overflow:auto;max-height:520px;direction:ltr}table{border-collapse:collapse;min-width:100%;
font:14px/1.6 Consolas,monospace;text-align:left;white-space:nowrap}td,th{padding:9px 14px}
th{font:600 13px/1.6 Arial;color:#2e5363;background:#e6eff2;position:sticky;top:0}
tr:nth-child(even){background:#f6fafb}tr:hover{background:#e2f5ef}td bdi{white-space:pre}
ul{padding:10px 15px 10px 32px;border-radius:8px;background:#fff3dc;color:#74470f}ul:empty{display:none}
.downloads{display:flex;flex-wrap:wrap;gap:8px;padding:0 18px 16px}.downloads a{background:#e2f5ef;
border-radius:8px;padding:6px 12px;overflow-wrap:anywhere;max-width:100%}li{overflow-wrap:anywhere}
section p{padding:0 18px 14px}footer{margin-top:16px;color:#435c69;font-size:14px}
.date-tools{display:flex;flex-wrap:wrap;gap:14px;align-items:end;padding:4px 18px 14px}
.date-tools label{display:grid;gap:4px;font-size:13px;font-weight:600;color:#2e5363}
.date-tools select,.date-tools input[type=search],.date-nav button{font:inherit;padding:7px 9px;
border:1px solid #8198a5;border-radius:6px;color:#142d40;background:white}
.date-tools label.date-check{display:flex;align-items:center;padding:7px 0}
.date-nav{display:flex;gap:8px;padding:12px 18px}.date-nav button:disabled{opacity:.5}
.date-tools[hidden],.date-nav[hidden]{display:none}
#date-count,.table-count{color:#435c69;font-variant-numeric:tabular-nums}
@media(max-width:700px){body{padding:12px}.stats{grid-template-columns:1fr 1fr}.stats div{font-size:13px}}
</style>""" + f"""
<header><h1>Network capture report</h1><p><bdi>{esc(title)}</bdi> &nbsp;&middot;&nbsp; <bdi>{scope}</bdi></p></header>
<div class="stats">{cards}</div>
<p class="overview">{summary}. Counts represent observed MAC addresses during the selected captures.
They do not measure simultaneous connections, people, or physical occupancy.</p>
<ul>{alerts}</ul>
{''.join(sections)}
<section><h2>Strings by SSID<a href="strings.txt" download>All strings &darr;</a></h2>
<p>{info}</p><div class="downloads">{downloads}</div></section>
<section><h2>Automatic inventory</h2>
<p>AP names can come from the LLDP System Name when the Port ID or Chassis ID matches the BSSID or an assigned management
MAC. SSDP names use a captured UPnP description matched to the device identifier.
A Multiple BSSID name comes from the transmitting AP identity and an advertised profile. An [inferred] name uses a supported
UniFi layout with recorded LLDP and repeated TSF agreement in that capture.</p>
<p>Optional local settings are read automatically from <code>ap_inventory.csv</code> and <code>test_macs.txt</code>
beside the captures. AP locations come from the inventory. Test addresses come from the supplied list or section metadata.
An empty name or unassigned location means the available information was insufficient.</p>
<div class="downloads"><a href="ap_inventory.csv" download>AP inventory CSV</a>
<a href="test_macs.txt" download>Test address list</a></div></section>
<footer>
<p>A single physical access point can advertise multiple BSSIDs. Blank SSID seen indicates an empty or zero-filled
SSID field. A name appears only if it was present in the same capture. Entries marked [hidden] have no recorded name.</p>
<p>Channel shows the advertised primary channel when available. Radio only means the channel was inferred from the recorded frequency.
 A question mark indicates insufficient evidence. Radio MHz lists the frequencies recorded when the frames were received.</p>
<p>Association OK means the capture includes a successful association response. Up and Down count frames sent and received by the client.
 One-way traffic is weaker evidence. Counts may include retransmissions and reflect only the capture period.</p>
<p>First seen and Last seen are the earliest and latest timed observations per client, BSSID and file.
Each time includes its UTC offset. Untimed observations appear as Undated. Times are recorded observations of the exact MAC address.</p>
<p>NetBIOS names include a hexadecimal suffix. Encrypted or fragmented requests may be missing.</p>
</footer><script id="report-interaction">{REPORT_JS}</script></html>"""


def fresh_folder(base):
    for i in range(1, 10001):
        dest = base if i == 1 else base.with_name(f"{base.name}_{i}")
        try:
            dest.mkdir(mode=0o700, parents=True)
            return dest
        except FileExistsError:
            continue
    raise OSError("Please choose another output folder.")


CAPTURE_SUFFIXES = {".cap", ".pcap", ".pcapng"}


def is_capture_header(f):
    head = f.read(4)
    return head in PCAP or head == SHB


def capture_file(p):
    # Keep damaged standard captures in the status report. Only inspect the
    # first four bytes of other regular files matched by the user's pattern.
    if not p.is_file():
        return False
    if p.suffix.lower() in CAPTURE_SUFFIXES:
        return True
    try:
        with p.open("rb") as f:
            return is_capture_header(f)
    except OSError:
        return False


@dataclass
class ArchiveCapture:
    archive: Path
    info: zipfile.ZipInfo

    @property
    def name(self):
        return self.archive.name + " / " + text_value(self.info.filename.encode("utf-8", "backslashreplace"))

    @property
    def parent(self):
        return self.archive.parent

    @property
    def stem(self):
        return self.archive.stem

    def __str__(self):
        return str(self.archive.parent / self.name)

    @contextmanager
    def open(self, mode):
        if mode != "rb":
            raise ValueError("ZIP members are read-only.")
        try:
            with zipfile.ZipFile(self.archive) as z, z.open(self.info) as member:
                yield member
        except (zipfile.BadZipFile, RuntimeError, EOFError, zlib.error, NotImplementedError) as exc:
            raise ValueError(f"Cannot read ZIP member: {exc}") from exc


def zip_captures(path, warnings):
    """Read an explicitly named ZIP without extracting or trusting member paths."""
    items = []
    try:
        with zipfile.ZipFile(path) as z:
            for info in z.infolist():
                if info.is_dir():
                    continue
                member = ArchiveCapture(path, info)
                if info.flag_bits & 1:
                    warnings.append(f"Skipped encrypted ZIP member {member.name}.")
                    continue
                try:
                    with z.open(info) as f:
                        if is_capture_header(f) or Path(info.filename).suffix.lower() in CAPTURE_SUFFIXES:
                            items.append(member)
                except (OSError, ValueError, zipfile.BadZipFile, RuntimeError, EOFError, zlib.error, NotImplementedError) as exc:
                    warnings.append(f"Skipped {member.name} - {exc}")
    except (OSError, zipfile.BadZipFile) as exc:
        warnings.append(f"Cannot read {path.name} - {exc}")
    if not items:
        warnings.append(f"No readable captures found in {path.name}.")
    return items


def expand_inputs(patterns):
    """Allow both quoted wildcard patterns and shell-expanded paths."""
    paths, warnings, seen = [], [], set()
    for spec in patterns:
        path = Path(spec).expanduser()
        pattern = str(path)
        # Windows does not accept wildcard characters in stat() calls.
        if "*" in pattern or "?" in pattern or ("[" in pattern and not path.is_file()):
            ext = path.suffix
            if ext.lower() in CAPTURE_SUFFIXES:
                pattern = pattern[:-len(ext)] + "." + "".join(
                    f"[{ch.lower()}{ch.upper()}]" for ch in ext[1:])
            matches = sorted((p for p in map(Path, glob.iglob(pattern, recursive=True))
                              if capture_file(p)), key=lambda p: (str(p).casefold(), str(p)))
        elif path.is_file():
            if path.suffix.lower() == ".zip" and not capture_file(path):
                if path.resolve() not in seen:
                    seen.add(path.resolve())
                    paths.extend(zip_captures(path.absolute(), warnings))
                continue
            if len(patterns) > 1 and not capture_file(path):
                continue
            matches = [path]
        elif path.is_dir() and len(patterns) > 1:
            continue
        else:
            matches = []
        if not matches:
            warnings.append(f"No capture files matched {spec}.")
        for p in matches:
            canonical = p.resolve()
            if canonical not in seen:
                seen.add(canonical)
                paths.append(p.absolute())
    if not paths:
        raise ValueError("No matching capture files. Try \"*\" or a ZIP path. " + " ".join(warnings[:3]))
    return paths, warnings


def load_settings(opt, paths, output, notes):
    """Reuse local settings once per report. Explicit paths always win."""
    common = len({p.parent for p in paths}) == 1
    parents = []
    if common:
        parents.append(paths[0].parent)
    if opt.out or common:
        parents.append(output)
    if common:
        parents.append(paths[0].parent / "Report")
    parents = list(dict.fromkeys(parents))

    def load(override, filename, reader):
        if override is not None:
            return reader(override)
        if not getattr(opt, "no_auto_settings", False):
            for folder in parents:
                candidate = folder / filename
                if folder.is_symlink() or candidate.is_symlink() or not candidate.is_file():
                    continue
                try:
                    value = reader(candidate)
                except (OSError, ValueError, csv.Error) as exc:
                    notes.append(f"Could not load optional {filename} from {folder.name}: {exc}")
                    continue
                # Ignore blank templates, including names reported on a previous run.
                if filename == "ap_inventory.csv":
                    value = {k: v for k, v in value.items() if v != Asset()}
                if value:
                    notes.append(f"Loaded {len(value)} saved entries from {folder.name}/{filename}.")
                    return value
        return reader(None)

    return (load(opt.inventory, "ap_inventory.csv", read_inventory),
            load(opt.test_macs, "test_macs.txt", read_test_macs))


def prepare_batch(paths, opt, assets):
    """Index announced APs before resolving names, without intermediate reports."""
    plans, bases = [], set()
    for i, path in enumerate(paths, 1):
        if sys.stdout and len(paths) > 1:
            print(f"Indexing {i}/{len(paths)}", flush=True)
        matches, announced = [], set()
        radio_anchors = defaultdict(set)
        mbssid = {}
        capture_tags = CaptureTestAddresses()
        try:
            selection = select_aps(path, opt.ssid, opt.exact_ssid, opt.include_hidden,
                                   matches, announced, capture_tags, radio_anchors, mbssid)
        except (OSError, ValueError) as exc:
            if len(paths) == 1:
                raise
            plans.append((None, [], None, None, None, str(exc)))
            continue
        bases.update(announced)
        plans.append((selection, matches, capture_tags, radio_anchors, mbssid, None))
    # Only an AP's own advertised BSSID can identify it automatically.
    # A different management interface must be declared by the operator.
    reserved = {a.management for a in assets.values() if a.management}
    current = {base: Asset() for base in map(mac, bases) if base not in reserved}
    current.update(assets)
    return plans, current


def run(opt):
    if not 3 <= opt.min_len <= 256:
        raise ValueError("--min-len must be between 3 and 256.")
    learned, filter_rows = defaultdict(set), []
    paths, notes = expand_inputs(opt.capture)
    multi = len(paths) > 1
    same_dir = len({p.parent for p in paths}) == 1
    if opt.out:
        base = opt.out.expanduser().absolute()
    elif multi:
        base = (paths[0].parent if same_dir else Path.cwd()) / "captures_report"
    else:
        base = paths[0].parent / (paths[0].stem + "_report")

    saved, tests = load_settings(opt, paths, base, notes)
    plans, assets = prepare_batch(paths, opt, saved)
    rows = ([], [], [])
    timeline = defaultdict(DailyObservation)
    ap_loads = defaultdict(StationLoad)
    files, test_address_rows, radio_links, mbssid_rows = [], [], [], []
    frames = good = 0
    with tempfile.SpooledTemporaryFile(max_size=1 << 20) as spool:
        groups = StringGroups(spool)
        for i, (path, plan) in enumerate(zip(paths, plans), 1):
            source = path.name if same_dir else str(path)
            if multi and sys.stdout:
                print(f"[{i}/{len(paths)}] {source}", flush=True)
            selection, matches, capture_tags, radio_anchors, mbssid, error = plan
            if error is not None:
                files.append((source, "Error", "", "", error))
                notes.append(f"Skipped {source} - {error}")
                continue
            recorded = RecordedLabels(assets)
            related = RelatedBssids(radio_anchors, capture_tags)
            try:
                result = analyze(path, opt.ssid, groups.add if opt.strings else None, opt.min_len,
                                 labels=recorded, selection=selection, capture_tags=capture_tags,
                                 day_utc=opt.utc, related=related)
            except (OSError, ValueError) as exc:
                if not multi:
                    raise
                groups.rollback()
                files.append((source, "Error", "", "", str(exc)))
                notes.append(f"Skipped {source} - {exc}")
                continue
            aps, counts, n, messages, extra_count = result
            captured_names = defaultdict(set)
            recorded.publish(captured_names)
            profile_rows, profile_names = observed_profile_names(
                mbssid, radio_anchors, captured_names, assets, aps, source)
            mbssid_rows.extend(profile_rows)
            for base_mac, name_options in captured_names.items():
                learned[base_mac].update(name_options)
            for alias, names in profile_names.items():
                learned[alias].update((name, MBSSID_NAME_SOURCE) for name in names)
            for alias, name, root, ch, subtype, matched, compared, difference, section, iface in related.matches(aps):
                learned[alias].add((name, INFERRED_AP_NAME))
                radio_links.append((alias, name, root, ch, subtype, matched, compared, difference, source, section, iface))
            add_daily(timeline, aps, source, tests)
            add_ap_load(ap_loads, aps, source)
            test_address_rows.extend(capture_tags.rows(source))
            filter_rows.extend((*row, source) for row in matches)
            good += 1
            frames += n
            groups.commit(aps, counts)
            for target, part in zip(rows, make_rows(aps, counts, opt.utc, tests)):
                target.extend((r + (source,) for r in part) if multi else part)
            files.append((source, "OK", n, extra_count, " | ".join(messages)))
            if not multi:
                notes.extend(messages)
            elif opt.ssid:
                for msg in messages:
                    if msg.startswith(("Unique spelling", "Multiple SSID", "Unnamed networks")) and msg not in notes:
                        notes.append(msg)
        if not good:
            raise ValueError("No readable captures. " + " | ".join(notes[:5]))
        tables = [(file, label, fields + (",File" if multi else ""), data)
                  for (file, label, fields), data in zip(TABLES, rows)]
        title = paths[0].name
        if multi:
            title = f"Processed {good} of {len(paths)} files"
            tables.append(("files.csv", "File status", "File,Status,Frames,Extra strings,Notes", files))
        labels, ap_rows, location_rows = summaries(rows, assets, learned)
        if opt.ssid:
            tables.append(("ssid_matches.csv", "SSID matches",
                           "Requested SSID,Status,Recorded SSID,BSSIDs,File", filter_rows))
        tables.extend([
            ("locations.csv", "Clients by AP location",
             "Level,Floor,Room,BSSIDs,Two-way,Review,Known test,Observed", location_rows),
            ("ap_totals.csv", "Client counts by access point",
             "BSSID,AP name,Name source,Floor,Room,Two-way,Review,Known test,Observed,SSID(s)", ap_rows)])
        if any(source == "Conflicting labels" for _, source in labels.values()):
            notes.append("Conflicting recorded names were left blank.")
        if not any(r[0] in ("Room", "Floor") for r in location_rows) and rows[0]:
            notes.append("No verified rooms or floors were available. Counts are shown by access point.")
        daily_rows, changes, multi_date_clients, days = daily_tables(timeline, labels, assets, opt.utc)
        tables.extend([(*DAILY_TABLE, daily_rows), (*CHANGES_TABLE, changes),
                       (*BSS_LOAD_TABLE, ap_load_rows(ap_loads, labels, opt.utc))])
        tables.append((*TEST_ADDRESSES_TABLE, test_address_rows))
        if mbssid_rows:
            tables.append((*MBSSID_TABLE, mbssid_rows))
        accepted = [row for row in radio_links if labels[row[0]] == (row[1], INFERRED_AP_NAME)]
        if accepted:
            tables.append((*RADIO_TABLE, accepted))
            notes.append(f"Inferred AP names for {len({row[0] for row in accepted})} BSSID(s). "
                         "The radio comparison is in ap_radio_links.csv.")
        out = fresh_folder(base)
        save_tables(out, tables)
        # Do not export unrelated records from automatically loaded local files.
        inventory_out = saved if opt.inventory else {k: v for k, v in saved.items() if k in labels}
        tests_out = tests if opt.test_macs else tests.intersection(r[2] for r in rows[1])
        starter_files(out, labels, inventory_out, tests_out)
        for file, group in GROUP_CSV.items():
            save_tables(out, [(file, group, tables[1][2], (r for r in rows[1] if r[CLIENT_GROUP] == group))])
        groups.export(out)
        document = report_html(title, opt.ssid, tables, frames, notes, groups.groups,
                               opt.min_len if opt.strings else None, labels, location_rows,
                               (daily_rows, multi_date_clients, days, getattr(opt, "date", "") or "", opt.utc))
        report = out / "report.html"
        report.write_text(document, encoding="utf-8")
    if sys.stdout:
        print(f"Files: {good}/{len(paths)} | Frames: {frames:,} | BSSIDs: {len({r[1] for r in rows[0]})}"
              f" | Requests: {sum(r[4] for r in rows[2])} | String files: {len(groups.groups)}")
        if filter_rows:
            matched_files = Counter(r[0] for r in filter_rows if r[3] > 0)
            for requested in dict.fromkeys(r[0] for r in filter_rows):
                hits = matched_files[requested]
                print(f'SSID "{requested}" matched in {hits}/{good} files')
        for level, floor, room, _, two, review, test, _ in location_rows:
            place = f"Floor {floor} / Room {room}" if floor and room else f"{level} {floor or room}".strip()
            print(f"{place} | Two-way: {two} | Review: {review} | Known test: {test}")
        def origin(row):
            return f"  [{row[-1]}]" if multi else ""

        for r in rows[0][:20]:
            print(f"AP  {ap_display(r[1], labels)}  ch {r[2]}  {r[0]}  "
                  f"({r[8]} two-way, {r[9]} review, {r[10]} test){origin(r)}")
        for r in rows[1][:30]:
            print(f"STA {r[2]}  ch {r[3]}  {r[1]}  {r[0]}  [{r[CLIENT_GROUP]} - {r[6]}]  {r[7]} to {r[8]}{origin(r)}")
        for r in rows[2][:12]:
            print(f"{r[0]:5}  {r[1]}  {r[2]}  x{r[4]}{origin(r)}")
        if any(len(tab) > lim for tab, lim in zip(rows, (20, 30, 12))):
            print("Preview only. Full results are in the CSV files.")
        for note in notes:
            print("! " + note)
        print(f"Report: {report}")
    return report


def desktop(parser):
    try:
        import tkinter as tk
        from tkinter import filedialog, messagebox, simpledialog
    except ImportError:
        parser.print_help()
        return 2
    try:
        root = tk.Tk()
    except tk.TclError:
        parser.print_help()
        return 2
    root.withdraw()
    try:
        files = filedialog.askopenfilenames(title="Select one or more capture files",
            filetypes=[("All files", "*"), ("Captures and ZIP", "*.cap *.pcap *.pcapng *.zip")])
        if not files:
            return 0
        value = simpledialog.askstring("SSID", "Enter SSIDs separated by commas or semicolons.\nLeave blank to include all networks.")
        if value is None:
            return 0
        ssids = parse_ssids([value]) if value.strip() else []
        # Settings may also be selected together with the captures in the first dialog.
        inventory = test_macs = None
        inputs = []
        for ref in map(Path, files):
            if ref.suffix.lower() == ".csv" and not capture_file(ref):
                if inventory is not None:
                    raise ValueError("Select only one inventory CSV.")
                inventory = ref
            elif ref.suffix.lower() == ".txt" and not capture_file(ref):
                if test_macs is not None:
                    raise ValueError("Select only one test address list.")
                test_macs = ref
            else:
                inputs.append(ref)
        if not inputs:
            raise ValueError("Select at least one capture file or ZIP archive.")
        hidden = bool(ssids) and messagebox.askyesno("Hidden networks",
            "Include unnamed Wi-Fi networks as separate [hidden] entries?")
        extra = messagebox.askyesno("Strings", "Include other printable strings from TCP and UDP payloads?\nThe output may contain private information.")
        report = run(argparse.Namespace(capture=inputs, out=None, ssid=ssids,
                     strings=extra, min_len=6, utc=False, exact_ssid=False, include_hidden=hidden,
                     inventory=inventory, test_macs=test_macs))
        messagebox.showinfo("Report", f"Your report is ready.\n{report}")
        return 0
    except (OSError, ValueError, csv.Error) as exc:
        messagebox.showerror("Error", str(exc))
        return 2
    finally:
        root.destroy()


def main():
    for stream in (sys.stderr, sys.stdout):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    parser = argparse.ArgumentParser(
        description="Automatic offline capture reports. Use only with permission. "
                    "Saved ap_inventory.csv and test_macs.txt beside the captures are optional.",
        epilog='Example: py cap_report.py "*.cap" "*.pcapng" --ssid "Home" "Guest" --strings')
    parser.add_argument("capture", nargs="+", help='Capture files or quoted patterns: "*", "*.cap", "**/*.pcapng". '
                        'Use "*" for captures with any or no extension. Specify ZIP files by path. Put inputs before --ssid.')
    parser.add_argument("-s", "--ssid", "--ap", nargs="+", action="extend", default=[],
                        help="Wi-Fi names, separate arguments or comma lists. Exact matches take priority, followed by unique spelling "
                             "variants that differ in case or spaces, underscores and hyphens.")
    parser.add_argument("--literal-ssid", action="append", default=[], metavar="NAME",
                        help="One unsplit name, including literal commas. Repeat as needed.")
    parser.add_argument("--no-auto-settings", action="store_true",
                        help="Ignore saved local settings unless explicitly supplied.")
    parser.add_argument("--inventory", type=Path, help="AP CSV with BSSID, Name, Floor, Room and Management MAC.")
    parser.add_argument("--test-macs", type=Path, help="Text file with one known test MAC per line.")
    parser.add_argument("--exact-ssid", action="store_true", help="Require a byte-for-byte SSID match.")
    parser.add_argument("--include-hidden", action="store_true",
                        help="Also list unnamed networks separately when using --ssid.")
    parser.add_argument("--strings", action="store_true",
                        help="Also include other printable ASCII runs in TCP/UDP payloads. Treat as private.")
    parser.add_argument("--date", type=report_date, metavar="YYYY-MM-DD",
                        help="Set the initial date in the HTML report. All dates are available in the date selector and CSV.")
    parser.add_argument("--utc", action="store_true", help="Use UTC for client timestamps and calendar dates.")
    parser.add_argument("--min-len", type=int, default=6, help="Minimum extra string length, 3-256 (default 6)")
    parser.add_argument("-o", "--out", type=Path, help="New report folder. Existing names receive a numeric suffix.")
    if len(sys.argv) == 1:
        return desktop(parser)
    opt = parser.parse_args()
    try:
        opt.ssid = parse_ssids(opt.ssid, opt.literal_ssid)
        run(opt)
    except (ValueError, OSError, csv.Error) as exc:
        parser.error(str(exc))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
