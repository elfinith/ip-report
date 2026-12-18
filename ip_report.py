# -*- coding: utf-8 -*-
r"""
ip_report.py — локальный генератор отчёта о геолокации и классификации IP-адресов
по файлу со списком «количество подключений — IP-адрес».

Запуск (из активированного виртуального окружения venv):
    python ip_report.py ip.txt -o report
    python ip_report.py ip.txt -o report --no-http
    python ip_report.py ip.txt -o report --fail2ban-csv IDS-Fail2Ban.csv --dnsbl
    python ip_report.py ip.txt -o report --email-to user@example.com ^
        --email-from report@example.com --smtp-host smtp.example.com ^
        --smtp-user report@example.com
    Пароль SMTP: переменная окружения IP_REPORT_SMTP_PASSWORD или --smtp-password.

Создание окружения и установка зависимостей:
    py -3 -m venv .venv-ip-report
    .\.venv-ip-report\Scripts\Activate.ps1
    python -m pip install -r requirements_ip_report.txt


Внешние источники:
  * DNS: PTR, FCrDNS, Team Cymru (ASN/страна/организация) — работают без HTTP.
  * HTTP (если доступен): GeoJS (город/регион/координаты), RDAP (возраст домена),
    проверка веб-заглушек.
  * Опционально: локальный CSV Fail2Ban, DNSBL (Spamhaus, SpamCop, Barracuda,
    UCEPROTECT), отправка файлов отчёта по SMTP (--email-to ...).

Зависимости для DOCX/XLSX: python-docx, openpyxl. Для диаграммы: Pillow.
PDF создаётся только если в системе найден LibreOffice (soffice/libreoffice).
CSV и TXT создаются всегда.
"""
from __future__ import annotations

import argparse
import csv
import collections
import concurrent.futures
import dataclasses
import datetime as dt
import getpass
import ipaddress
import json
import logging
import math
import mimetypes
import os
import pathlib
import random
import re
import shutil
import smtplib
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from email.message import EmailMessage
from email.utils import formataddr, formatdate, getaddresses, parseaddr
from typing import Any, Optional

# ---------------------------------------------------------------------------
# Опциональные зависимости
# ---------------------------------------------------------------------------
try:
    from docx import Document
    from docx.enum.table import WD_TABLE_ALIGNMENT
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    from docx.shared import Cm, Pt, RGBColor
    DOCX_AVAILABLE = True
except Exception:  # pragma: no cover
    DOCX_AVAILABLE = False

try:
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
    from openpyxl.utils import get_column_letter
    from openpyxl.worksheet.table import Table, TableStyleInfo
    XLSX_AVAILABLE = True
except Exception:  # pragma: no cover
    XLSX_AVAILABLE = False

try:
    from PIL import Image, ImageDraw, ImageFont
    PIL_AVAILABLE = True
except Exception:  # pragma: no cover
    PIL_AVAILABLE = False

# ---------------------------------------------------------------------------
# Константы
# ---------------------------------------------------------------------------
APP_NAME = "ip_report.py"
VERSION = "1.0"

LOG = logging.getLogger(APP_NAME)
UA = f"{APP_NAME}/{VERSION} (+local IP report generator)"

GEOJS_URL = "https://get.geojs.io/v1/ip/geo.json"
RDAP_URL = "https://rdap.org/domain/{domain}"

DNS_TYPE_A = 1
DNS_TYPE_PTR = 12
DNS_TYPE_TXT = 16

CATEGORY_ORDER = [
    "legit",
    "suspicious",
    "scanner",
    "other",
    "unverified_noptr",
    "unverified_newdomain",
]
CATEGORY_LABELS = {
    "legit": "Легитимная почтовая инфраструктура",
    "suspicious": "Подозрительные (высокий риск)",
    "scanner": "Сканеры (безвредные)",
    "other": "Абонентские/облачные/не почтовые",
    "unverified_noptr": "Не подтверждено (нет PTR)",
    "unverified_newdomain": "Не подтверждено (новый домен)",
}
CATEGORY_COLORS = {
    "legit": "C6EFCE",
    "suspicious": "FFC7CE",
    "scanner": "E4DFEC",
    "other": "FCE4D6",
    "unverified_noptr": "EDEDED",
    "unverified_newdomain": "FFF2CC",
}
CATEGORY_FONT_COLORS = {
    "legit": "006100",
    "suspicious": "9C0006",
    "scanner": "4C3D6E",
    "other": "833C0C",
    "unverified_noptr": "3F3F3F",
    "unverified_newdomain": "7F6000",
}

COUNTRY_NAMES_RU = {
    "RU": "Россия", "CA": "Канада", "US": "США", "CN": "Китай", "HK": "Гонконг",
    "IE": "Ирландия", "SG": "Сингапур", "NL": "Нидерланды", "DE": "Германия",
    "FR": "Франция", "SE": "Швеция", "GB": "Великобритания", "NO": "Норвегия",
    "TW": "Тайвань", "TH": "Таиланд", "KZ": "Казахстан", "SI": "Словения",
    "IN": "Индия", "BR": "Бразилия", "CO": "Колумбия", "AE": "ОАЭ",
    "AL": "Албания", "VN": "Вьетнам", "KE": "Кения", "AR": "Аргентина",
    "TR": "Турция", "PT": "Португалия", "KR": "Южная Корея", "LT": "Литва",
    "BE": "Бельгия", "PL": "Польша", "UA": "Украина", "BY": "Беларусь",
    "CZ": "Чехия", "SK": "Словакия", "HU": "Венгрия", "RO": "Румыния",
    "BG": "Болгария", "GR": "Греция", "ES": "Испания", "IT": "Италия",
    "CH": "Швейцария", "AT": "Австрия", "FI": "Финляндия", "DK": "Дания",
    "EE": "Эстония", "LV": "Латвия", "MD": "Молдавия", "GE": "Грузия",
    "AM": "Армения", "AZ": "Азербайджан", "UZ": "Узбекистан", "KG": "Киргизия",
    "IL": "Израиль", "IR": "Иран", "IQ": "Ирак", "SA": "Саудовская Аравия",
    "EG": "Египет", "ZA": "Южная Африка", "NG": "Нигерия", "PK": "Пакистан",
    "BD": "Бангладеш", "ID": "Индонезия", "MY": "Малайзия", "PH": "Филиппины",
    "JP": "Япония", "AU": "Австралия", "NZ": "Новая Зеландия", "MX": "Мексика",
    "CL": "Чили", "PE": "Перу", "VE": "Венесуэла", "RS": "Сербия",
    "HR": "Хорватия", "BA": "Босния и Герцеговина", "ME": "Черногория",
    "MK": "Северная Македония", "CY": "Кипр", "MT": "Мальта",
    "IS": "Исландия", "LU": "Люксембург",
}

PROVIDER_GROUPS = [
    ("Microsoft 365 / Exchange Online", {"outlook.com"}),
    ("NetEase (163.com, ntesmail.com, netease.com)", {"163.com", "ntesmail.com", "netease.com"}),
    ("Google (Gmail / Workspace)", {"google.com"}),
    ("Яндекс", {"yandex.net", "yandex.ru"}),
    ("Mail.ru / VK", {"mail.ru", "vk.com"}),
]

# Домены, которые по PTR относятся к абонентским/облачным/хостинговым,
# а не к почтовым шлюзам. Список можно дополнять по своему опыту.
NON_MAIL_BASE_DOMAINS = {
    "googleusercontent.com", "datapacket.com", "handyhost.ru", "colodee.net",
    "pfcloud.network", "ropot.net", "servlinktelecom.com", "abissnet.al",
    "micronet.in", "soipl.co.in", "ctbctelecom.com.br", "tigo.com.co",
    "redpower.com.ar", "airtelkenya.com", "redcom.ru", "viettel.vn",
    "hinet.net", "163data.com.cn", "allertonfamily.org.uk", "ib.systems",
    "funcancer.com", "amazonaws.com", "cloudfront.net", "azure.com",
    "googleapis.com", "digitalocean.com", "linode.com", "vultr.com",
    "hetzner.com", "ovh.net", "ovh.com", "leaseweb.com", "selectel.ru",
    "timeweb.ru", "beget.com", "beget.ru", "adminvps.ru", "mts-cloud.ru",
}

NON_MAIL_PTR_HINTS = (
    "dynamic", "broadband", "adsl", "dsl", "ppp", "pool", "residential",
    "mobile", "wireless", "hotspot", "vpn", "tor-exit", "client-", "pppoe",
)

SCANNER_HINTS = (
    "censys", "shadowserver", "stretchoid", "scanner.", "internet-census",
    "securityspace", "email-probes", "scan-", "researchscan", "modat",
)
SCANNER_ASN_HINTS = (
    "censys", "shadowserver", "stretchoid", "rapid7", "modat", "internet census",
)

DEFAULT_PAGE_MARKERS = (
    "test page for the http server",
    "test page for the nginx http server",
    "welcome to nginx",
    "welcome to centos",
    "apache2 ubuntu default page",
    "apache2 debian default page",
    "default web site page",
    "iis windows server",
    "site not found",
    "this domain is for sale",
    "domain is parked",
    "web server default page",
)

TWO_LEVEL_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "com.au", "net.au",
    "org.au", "com.br", "net.br", "org.br", "com.cn", "net.cn", "org.cn",
    "com.hk", "com.tw", "com.sg", "com.tr", "com.co", "com.ar", "com.mx",
    "co.jp", "ne.jp", "or.jp", "co.kr", "co.in", "co.nz", "co.za",
    "com.ru", "net.ru", "org.ru", "pp.ru", "com.ua", "in.ua", "com.kz",
}

DNSBL_PROVIDERS = (
    ("zen.spamhaus.org", "Spamhaus ZEN"),
    ("bl.spamcop.net", "SpamCop"),
    ("b.barracudacentral.org", "Barracuda"),
    ("dnsbl-1.uceprotect.net", "UCEPROTECT L1"),
)

# ---------------------------------------------------------------------------
# Вспомогательные функции
# ---------------------------------------------------------------------------
def fmt_int(value: int) -> str:
    # Обычный пробел, а не U+202F: так логи и консоль остаются читаемыми
    # в кодовых страницах Windows (cp1251/cp866).
    return f"{int(value):,}".replace(",", " ")


def pct(value: float) -> str:
    return f"{value * 100:.2f}%".replace(".", ",")


def plural_ru(n: int, forms: tuple[str, str, str]) -> str:
    n = abs(int(n))
    if n % 10 == 1 and n % 100 != 11:
        return forms[0]
    if 2 <= n % 10 <= 4 and not (12 <= n % 100 <= 14):
        return forms[1]
    return forms[2]


def connections_word(n: int) -> str:
    return plural_ru(n, ("подключение", "подключения", "подключений"))


def ip_word(n: int) -> str:
    return plural_ru(n, ("IP-адрес", "IP-адреса", "IP-адресов"))


def read_text_with_fallback(path: pathlib.Path) -> str:
    for enc in ("utf-8-sig", "utf-8", "cp1251", "cp866"):
        try:
            return path.read_text(encoding=enc)
        except UnicodeDecodeError:
            continue
    return path.read_text(encoding="utf-8", errors="replace")


def base_domain(hostname: str) -> str:
    if not hostname:
        return ""
    host = hostname.strip().rstrip(".").lower()
    parts = [p for p in host.split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    last2 = ".".join(parts[-2:])
    if last2 in TWO_LEVEL_SUFFIXES:
        return ".".join(parts[-3:])
    return last2


def parse_int_loose(text: str) -> Optional[int]:
    m = re.search(r"\d+", text)
    if not m:
        return None
    try:
        return int(m.group(0))
    except ValueError:
        return None


# ---------------------------------------------------------------------------
# Модель записей
# ---------------------------------------------------------------------------
@dataclass
class IpRecord:
    ip: str
    connections: int
    ptr: str = ""
    ptr_domain: str = ""
    fcrdns: bool = False
    shared_ptr: bool = False
    asn: str = ""
    asn_name: str = ""
    country_code: str = ""
    country: str = ""
    region: str = ""
    city: str = ""
    latitude: str = ""
    longitude: str = ""
    timezone: str = ""
    domain_age_days: Optional[int] = None
    domain_registered: str = ""
    web_default_page: bool = False
    fail2ban_bans: int = 0
    fail2ban_services: list[str] = field(default_factory=list)
    dnsbl_listings: list[str] = field(default_factory=list)
    category: str = ""
    reason: str = ""

    def category_label(self) -> str:
        return CATEGORY_LABELS.get(self.category, self.category or "")

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)

    def to_excel_row(self, total_connections: int) -> list[Any]:
        return [
            self.ip,
            self.connections,
            (self.connections / total_connections) if total_connections else 0,
            self.category_label(),
            self.country_code,
            self.country or COUNTRY_NAMES_RU.get(self.country_code, self.country_code),
            self.region,
            self.city,
            self.asn,
            self.asn_name,
            self.ptr or "—",
            "Да" if self.fcrdns else "Нет",
            self.ptr_domain or "—",
            self.domain_age_days if self.domain_age_days is not None else "",
            self.domain_registered,
            self.reason,
            self.latitude,
            self.longitude,
            self.timezone,
        ]


# ---------------------------------------------------------------------------
# Парсинг входного файла
# ---------------------------------------------------------------------------
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def parse_input_file(path: pathlib.Path) -> tuple[list[IpRecord], dict[str, Any]]:
    text = read_text_with_fallback(path)
    counts: collections.Counter[str] = collections.Counter()
    warnings: list[str] = []
    ignored_lines = 0
    for lineno, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        ips = IPV4_RE.findall(line)
        if not ips:
            if re.search(r"[0-9a-fA-F:]{2,}:", line):
                warnings.append(f"строка {lineno}: IPv6 пока не поддерживается, пропущено")
            else:
                ignored_lines += 1
            continue
        if len(ips) > 1:
            warnings.append(f"строка {lineno}: найдено несколько IPv4, используется первый")
        ip = ips[0]
        try:
            ipaddress.IPv4Address(ip)
        except ValueError:
            warnings.append(f"строка {lineno}: некорректный IPv4 {ip!r}, пропущено")
            continue
        rest = line.replace(ip, " ", 1)
        count = parse_int_loose(rest)
        if count is None:
            count = 1
        counts[ip] += max(0, count)
    records = [IpRecord(ip=ip, connections=c) for ip, c in counts.items()]
    records.sort(key=lambda r: (-r.connections, r.ip))
    meta = {
        "lines_total": len(text.splitlines()),
        "ips": len(records),
        "connections": sum(r.connections for r in records),
        "ignored_lines": ignored_lines,
        "warnings": warnings,
    }
    return records, meta


# ---------------------------------------------------------------------------
# DNS-клиент (UDP) — PTR, A, TXT
# ---------------------------------------------------------------------------
def _encode_dns_name(name: str) -> bytes:
    if name.endswith("."):
        name = name[:-1]
    out = bytearray()
    for label in name.split("."):
        label_bytes = label.encode("idna") if label else b""
        if len(label_bytes) > 63:
            raise ValueError(f"DNS label too long: {label!r}")
        out.append(len(label_bytes))
        out.extend(label_bytes)
    out.append(0)
    return bytes(out)


def _decode_dns_name(data: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    jumped = False
    orig_offset = offset
    while True:
        if offset >= len(data):
            break
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if (length & 0xC0) == 0xC0:
            if offset + 1 >= len(data):
                break
            if not jumped:
                orig_offset = offset + 2
            jumped = True
            offset = ((length & 0x3F) << 8) | data[offset + 1]
            continue
        offset += 1
        labels.append(data[offset:offset + length].decode("ascii", "replace"))
        offset += length
    return ".".join(labels), (orig_offset if jumped else offset)


class DnsResolver:
    """Минимальный DNS-клиент: PTR, A и TXT через UDP."""

    def __init__(self, servers: list[str], timeout: float = 4.0, retries: int = 2):
        self.servers = servers or ["8.8.8.8", "1.1.1.1"]
        self.timeout = timeout
        self.retries = retries

    def query(self, name: str, qtype: int) -> list[str]:
        qname = name.rstrip(".") + "."
        packet_name = _encode_dns_name(qname)
        for _attempt in range(self.retries + 1):
            for server in self.servers:
                tid = random.randint(0, 65535)
                packet = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)
                packet += packet_name + struct.pack("!HH", qtype, 1)
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.settimeout(self.timeout)
                try:
                    sock.sendto(packet, (server, 53))
                    data, _ = sock.recvfrom(8192)
                except (socket.timeout, OSError):
                    continue
                finally:
                    sock.close()
                try:
                    rid, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", data[:12])
                    if rid != tid:
                        continue
                    if flags & 0x000F:
                        return []
                    offset = 12
                    for _ in range(qdcount):
                        _, offset = _decode_dns_name(data, offset)
                        offset += 4
                    answers: list[str] = []
                    for _ in range(ancount):
                        _, offset = _decode_dns_name(data, offset)
                        if offset + 10 > len(data):
                            break
                        rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", data[offset:offset + 10])
                        offset += 10
                        rdata_offset = offset
                        rdata = data[offset:offset + rdlen]
                        offset += rdlen
                        if rtype == DNS_TYPE_A and rdlen == 4:
                            answers.append(socket.inet_ntoa(rdata))
                        elif rtype == DNS_TYPE_PTR:
                            ptr_name, _ = _decode_dns_name(data, rdata_offset)
                            if ptr_name:
                                answers.append(ptr_name.rstrip("."))
                        elif rtype == DNS_TYPE_TXT:
                            parts: list[str] = []
                            pos = 0
                            while pos < len(rdata):
                                ln = rdata[pos]
                                pos += 1
                                if pos + ln > len(rdata):
                                    break
                                parts.append(rdata[pos:pos + ln].decode("utf-8", "replace"))
                                pos += ln
                            answers.append("".join(parts))
                    return answers
                except Exception:
                    continue
        return []

    def ptr(self, ip: str) -> str:
        rev = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
        answers = self.query(rev, DNS_TYPE_PTR)
        return answers[0] if answers else ""

    def a(self, hostname: str) -> list[str]:
        return self.query(hostname, DNS_TYPE_A)

    def txt(self, name: str) -> list[str]:
        return self.query(name, DNS_TYPE_TXT)


def detect_dns_servers() -> list[str]:
    env = os.environ.get("IP_REPORT_DNS", "").strip()
    if env:
        return [x.strip() for x in env.split(",") if x.strip()]
    servers: list[str] = []

    def add_candidates(line: str) -> None:
        for ip in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", line):
            if ip not in servers:
                servers.append(ip)

    try:
        if os.name == "nt":
            proc = subprocess.run(
                ["ipconfig", "/all"],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=15,
            )
            lines = proc.stdout.splitlines()
            for i, line in enumerate(lines):
                if re.search(r"\bDNS\b", line, re.IGNORECASE) or "DNS-сервер" in line.lower():
                    add_candidates(line)
                    for j in range(i + 1, min(i + 4, len(lines))):
                        nxt = lines[j].strip()
                        if not nxt:
                            break
                        if re.match(r"^(?:\d{1,3}\.){3}\d{1,3}(?:\s|,|$)", nxt):
                            add_candidates(nxt)
                        else:
                            break
        elif pathlib.Path("/etc/resolv.conf").exists():
            for line in pathlib.Path("/etc/resolv.conf").read_text(errors="replace").splitlines():
                if line.strip().startswith("nameserver"):
                    add_candidates(line)
        elif shutil.which("scutil"):
            proc = subprocess.run(["scutil", "--dns"], capture_output=True, text=True, errors="replace", timeout=10)
            for line in proc.stdout.splitlines():
                if "nameserver[" in line:
                    add_candidates(line)
    except Exception:
        pass
    if not servers:
        servers = ["8.8.8.8", "1.1.1.1"]
    return servers


def dns_enrich(records: list[IpRecord], resolver: DnsResolver, threads: int) -> None:
    LOG.info("DNS: PTR для %s адресов...", len(records))
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(threads, 64))) as ex:
        future_map = {ex.submit(resolver.ptr, r.ip): r for r in records}
        for fut in concurrent.futures.as_completed(future_map):
            rec = future_map[fut]
            try:
                ptr = fut.result()
            except Exception:
                ptr = ""
            rec.ptr = ptr
            rec.ptr_domain = base_domain(ptr)

    LOG.info("DNS: FCrDNS...")
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(threads, 64))) as ex:
        future_map = {ex.submit(resolver.a, r.ptr): r for r in records if r.ptr}
        for fut in concurrent.futures.as_completed(future_map):
            rec = future_map[fut]
            try:
                addresses = fut.result()
            except Exception:
                addresses = []
            rec.fcrdns = rec.ip in addresses

    by_ptr: dict[str, list[IpRecord]] = collections.defaultdict(list)
    for r in records:
        if r.ptr:
            by_ptr[r.ptr].append(r)
    for group in by_ptr.values():
        # «Общий PTR» подтверждает только те адреса, у которых FCrDNS не прошёл,
        # но в той же группе есть хотя бы один адрес с подтверждённым FCrDNS.
        if len(group) > 1 and any(x.fcrdns for x in group):
            for x in group:
                if not x.fcrdns:
                    x.shared_ptr = True

    LOG.info("DNS: Team Cymru ASN/страна...")
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(threads, 64))) as ex:
        future_map = {
            ex.submit(resolver.txt, ".".join(reversed(r.ip.split("."))) + ".origin.asn.cymru.com"): r
            for r in records
        }
        for fut in concurrent.futures.as_completed(future_map):
            rec = future_map[fut]
            try:
                answers = fut.result()
            except Exception:
                answers = []
            if not answers:
                continue
            parts = [p.strip() for p in answers[0].split("|")]
            if parts:
                rec.asn = parts[0].split()[0] if parts[0].split() else ""
            if len(parts) >= 3:
                rec.country_code = rec.country_code or parts[2]
    asns = sorted({r.asn for r in records if r.asn})
    asn_names: dict[str, str] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(threads, 32))) as ex:
        future_map = {ex.submit(resolver.txt, f"AS{a}.asn.cymru.com"): a for a in asns}
        for fut in concurrent.futures.as_completed(future_map):
            asn = future_map[fut]
            try:
                answers = fut.result()
            except Exception:
                answers = []
            if answers:
                parts = [p.strip() for p in answers[0].split("|")]
                if len(parts) >= 5:
                    asn_names[asn] = parts[-1]
    for r in records:
        if r.asn:
            r.asn_name = asn_names.get(r.asn, r.asn_name)


# ---------------------------------------------------------------------------
# HTTP-утилиты
# ---------------------------------------------------------------------------
def http_get_bytes(url: str, timeout: float, headers: Optional[dict[str, str]] = None) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": UA, **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def http_get_json(url: str, timeout: float, headers: Optional[dict[str, str]] = None) -> Any:
    raw = http_get_bytes(url, timeout, headers)
    return json.loads(raw.decode("utf-8", "replace"))


def probe_geojs(url: str, timeout: float) -> bool:
    try:
        data = http_get_json(f"{url}?ip=8.8.8.8", timeout)
        return bool(data)
    except Exception as exc:
        LOG.debug("GeoJS probe failed: %s", exc)
        return False


def probe_rdap(url_template: str, timeout: float) -> bool:
    try:
        data = http_get_json(url_template.format(domain="example.com"), timeout, {"Accept": "application/rdap+json"})
        return isinstance(data, dict) and bool(data.get("events"))
    except Exception as exc:
        LOG.debug("RDAP probe failed: %s", exc)
        return False


def geojs_enrich(records: list[IpRecord], api_url: str, timeout: float) -> None:
    LOG.info("GeoJS: геолокация/город...")
    chunk_size = 80
    for start in range(0, len(records), chunk_size):
        chunk = records[start:start + chunk_size]
        url = api_url + "?ip=" + ",".join(r.ip for r in chunk)
        try:
            data = http_get_json(url, timeout)
        except Exception as exc:
            LOG.warning("GeoJS: не удалось получить данные для %s адресов: %s", len(chunk), exc)
            continue
        items = data if isinstance(data, list) else [data]
        by_ip: dict[str, dict[str, Any]] = {}
        for item in items:
            if isinstance(item, dict) and item.get("ip"):
                by_ip[item["ip"]] = item
        for r in chunk:
            item = by_ip.get(r.ip)
            if not item:
                continue
            r.country = item.get("country") or r.country
            r.country_code = item.get("country_code") or r.country_code
            r.region = item.get("region") or r.region
            r.city = item.get("city") or r.city
            r.latitude = str(item.get("latitude") or r.latitude)
            r.longitude = str(item.get("longitude") or r.longitude)
            r.timezone = item.get("timezone") or r.timezone
            if not r.asn and item.get("asn") is not None:
                r.asn = str(item.get("asn"))
            if not r.asn_name:
                r.asn_name = item.get("organization_name") or item.get("organization") or r.asn_name


# ---------------------------------------------------------------------------
# RDAP: возраст домена
# ---------------------------------------------------------------------------
def parse_rdap_registration(data: Any) -> Optional[str]:
    if not isinstance(data, dict):
        return None
    dates: list[str] = []
    for ev in data.get("events") or []:
        if not isinstance(ev, dict):
            continue
        action = str(ev.get("eventAction") or "").lower()
        if action in ("registration", "registered", "created"):
            value = ev.get("eventDate")
            if isinstance(value, str):
                dates.append(value)
    return min(dates) if dates else None


def rdap_enrich(records: list[IpRecord], url_template: str, timeout: float, threads: int) -> None:
    domains = sorted({r.ptr_domain for r in records if r.ptr_domain})
    if not domains:
        return
    LOG.info("RDAP: возраст %s доменов...", len(domains))
    results: dict[str, Optional[int]] = {}
    registered: dict[str, str] = {}

    def fetch(domain: str) -> tuple[str, Optional[str]]:
        try:
            data = http_get_json(url_template.format(domain=urllib.parse.quote(domain)), timeout,
                                 {"Accept": "application/rdap+json"})
            return domain, parse_rdap_registration(data)
        except Exception as exc:
            LOG.debug("RDAP %s: %s", domain, exc)
            return domain, None

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(threads, 12))) as ex:
        future_map = {ex.submit(fetch, d): d for d in domains}
        for fut in concurrent.futures.as_completed(future_map):
            domain, reg = fut.result()
            if not reg:
                continue
            try:
                reg_dt = dt.datetime.fromisoformat(reg.replace("Z", "+00:00"))
                if reg_dt.tzinfo is None:
                    reg_dt = reg_dt.replace(tzinfo=dt.timezone.utc)
                age = (dt.datetime.now(dt.timezone.utc) - reg_dt.astimezone(dt.timezone.utc)).days
                results[domain] = max(0, age)
                registered[domain] = reg_dt.date().isoformat()
            except Exception as exc:
                LOG.debug("RDAP %s: не удалось разобрать дату %r: %s", domain, reg, exc)
    for r in records:
        if r.ptr_domain in results:
            r.domain_age_days = results[r.ptr_domain]
            r.domain_registered = registered.get(r.ptr_domain, "")


# ---------------------------------------------------------------------------
# Проверка веб-заглушек
# ---------------------------------------------------------------------------
def fetch_default_page_status(domain: str, timeout: float) -> bool:
    for scheme in ("https", "http"):
        try:
            raw = http_get_bytes(f"{scheme}://{domain}/", timeout, {"Accept": "text/html,application/xhtml+xml"})
            text = raw.decode("utf-8", "replace").lower()
            if any(marker in text for marker in DEFAULT_PAGE_MARKERS):
                return True
        except Exception:
            continue
    return False


def web_check(records: list[IpRecord], timeout: float, threshold: int, threads: int) -> None:
    candidate_domains = sorted({
        r.ptr_domain for r in records
        if r.ptr_domain and r.connections >= threshold
        and (r.domain_age_days is None or r.domain_age_days < 365)
    })
    if not candidate_domains:
        return
    LOG.info("Веб-проверка: %s доменов...", len(candidate_domains))
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(threads, 8))) as ex:
        future_map = {ex.submit(fetch_default_page_status, d, timeout): d for d in candidate_domains}
        found: dict[str, bool] = {}
        for fut in concurrent.futures.as_completed(future_map):
            d = future_map[fut]
            try:
                found[d] = bool(fut.result())
            except Exception:
                found[d] = False
    for r in records:
        if r.ptr_domain in found and found[r.ptr_domain]:
            r.web_default_page = True


# ---------------------------------------------------------------------------
# Fail2Ban и DNSBL
# ---------------------------------------------------------------------------
def load_fail2ban_csv(path: pathlib.Path) -> dict[str, tuple[int, list[str]]]:
    resolved = path.expanduser()
    if not resolved.exists():
        LOG.warning("Fail2Ban CSV не найден: %s", resolved)
        return {}
    text = read_text_with_fallback(resolved)
    first = text.splitlines()[0] if text.splitlines() else ""
    delimiter = ";" if ";" in first else ","
    rows = list(csv.reader(text.splitlines(), delimiter=delimiter))
    if not rows:
        return {}
    header = rows[0]
    ip_idx = 3
    for i, cell in enumerate(header):
        if "ip" in cell.lower() and "источник" not in cell.lower():
            ip_idx = i
            break
    counts: collections.Counter[str] = collections.Counter()
    services: dict[str, list[str]] = collections.defaultdict(list)
    for row in rows[1:]:
        if len(row) <= ip_idx:
            continue
        ip = row[ip_idx].strip()
        if not IPV4_RE.fullmatch(ip):
            continue
        event = row[1].strip().lower() if len(row) > 1 else ""
        service = row[2].strip() if len(row) > 2 else ""
        if event in ("ban", "banned", "бан"):
            counts[ip] += 1
            if service and service not in services[ip]:
                services[ip].append(service)
    result = {ip: (n, services.get(ip, [])) for ip, n in counts.items()}
    LOG.info("Fail2Ban: найдено %s IP-адресов с событиями Ban", len(result))
    return result


def dnsbl_check(records: list[IpRecord], resolver: DnsResolver, threshold: int, threads: int) -> None:
    candidates = [
        r for r in records
        if (not r.fcrdns) or (not r.ptr) or r.connections >= threshold
        or (r.domain_age_days is not None and r.domain_age_days < 365)
    ]
    if not candidates:
        return
    LOG.info("DNSBL: проверка %s адресов по %s спискам...", len(candidates), len(DNSBL_PROVIDERS))
    results: dict[str, list[str]] = collections.defaultdict(list)

    def check(ip: str, zone: str, name: str) -> Optional[str]:
        rev = ".".join(reversed(ip.split("."))) + "." + zone
        try:
            answers = resolver.query(rev, DNS_TYPE_A)
        except Exception:
            return None
        for ans in answers:
            if ans.startswith("127.") and not ans.startswith("127.255.255."):
                return name
        return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(threads, 32))) as ex:
        future_map = {}
        for r in candidates:
            for zone, name in DNSBL_PROVIDERS:
                future_map[ex.submit(check, r.ip, zone, name)] = (r.ip, name)
        for fut in concurrent.futures.as_completed(future_map):
            ip, name = future_map[fut]
            try:
                found = fut.result()
            except Exception:
                found = None
            if found and found not in results[ip]:
                results[ip].append(found)
    for r in records:
        r.dnsbl_listings = results.get(r.ip, [])


# ---------------------------------------------------------------------------
# Классификация
# ---------------------------------------------------------------------------
def is_scanner(r: IpRecord) -> bool:
    text = f"{r.ptr} {r.asn_name}".lower()
    return any(k in text for k in SCANNER_HINTS) or any(k in r.asn_name.lower() for k in SCANNER_ASN_HINTS)


def is_non_mail_network(r: IpRecord) -> bool:
    if not r.ptr:
        return False
    ptr_l = r.ptr.lower()
    if any(h in ptr_l for h in NON_MAIL_PTR_HINTS):
        return True
    if r.ptr_domain in NON_MAIL_BASE_DOMAINS:
        return True
    org_l = r.asn_name.lower()
    if any(k in org_l for k in ("hosting", "vpn", "proxy", "cloud", "vps", "dedicated")):
        if not any(k in ptr_l for k in ("mail", "mx", "smtp", "mta", "relay", "sender", "gate", "forward", "out", "bulk")):
            return True
    return False


def classify(records: list[IpRecord], threshold: int, new_domain_days: int) -> None:
    for r in records:
        reasons: list[str] = []
        suspicious = False

        if r.fail2ban_bans > 0:
            services = ", ".join(r.fail2ban_services) if r.fail2ban_services else "сервис не указан"
            reasons.append(
                f"Fail2Ban: {r.fail2ban_bans} {plural_ru(r.fail2ban_bans, ('бан', 'бана', 'банов'))} ({services})"
            )
            suspicious = True

        if r.dnsbl_listings:
            strong = any(name.startswith("Spamhaus") for name in r.dnsbl_listings)
            reasons.append("DNSBL: " + ", ".join(r.dnsbl_listings))
            if strong or len(set(r.dnsbl_listings)) >= 2:
                suspicious = True

        ptr_ok = r.fcrdns or r.shared_ptr
        if r.ptr and not ptr_ok and r.connections >= threshold:
            reasons.append(f"PTR {r.ptr} не подтверждается A-записью (FCrDNS), подключений {fmt_int(r.connections)}")
            suspicious = True

        if r.domain_age_days is not None and r.domain_age_days < 365 and r.connections >= threshold:
            reasons.append(
                f"домен {r.ptr_domain} зарегистрирован {r.domain_registered or '—'} "
                f"({r.domain_age_days} дн. назад), подключений {fmt_int(r.connections)}"
            )
            suspicious = True

        if r.web_default_page:
            reasons.append(
                f"на домене отдаётся стандартная веб-заглушка (подключений {fmt_int(r.connections)})"
            )
            if r.connections >= threshold:
                suspicious = True

        if suspicious:
            r.category = "suspicious"
            r.reason = "; ".join(reasons)
            continue

        if is_scanner(r):
            r.category = "scanner"
            r.reason = "интернет-сканер: " + (r.asn_name or r.ptr or "PTR")
            continue

        if not r.ptr:
            r.category = "unverified_noptr"
            r.reason = "PTR отсутствует; владелец не подтверждён"
            continue

        if not ptr_ok:
            r.category = "other"
            r.reason = f"PTR {r.ptr} не подтверждается A-записью (FCrDNS); почтовый шлюз не подтверждён"
            continue

        if r.domain_age_days is not None and r.domain_age_days < new_domain_days:
            r.category = "unverified_newdomain"
            r.reason = (
                f"домен {r.ptr_domain} зарегистрирован {r.domain_registered or '—'} "
                f"({r.domain_age_days} дн. назад); требуется проверка"
            )
            continue

        if is_non_mail_network(r):
            r.category = "other"
            if r.ptr_domain in NON_MAIL_BASE_DOMAINS:
                r.reason = "PTR указывает на абонентскую/облачную/хостинговую сеть"
            elif any(h in r.ptr.lower() for h in NON_MAIL_PTR_HINTS):
                r.reason = "PTR содержит признак динамического/абонентского адреса"
            else:
                r.reason = "организация/сеть не относится к почтовой инфраструктуре"
            continue

        r.category = "legit"
        if r.shared_ptr and not r.fcrdns:
            r.reason = "PTR и FCrDNS подтверждены (общий PTR для нескольких адресов)"
        else:
            r.reason = "PTR и FCrDNS подтверждены"


# ---------------------------------------------------------------------------
# Статистика
# ---------------------------------------------------------------------------
def compute_stats(records: list[IpRecord], meta: dict[str, Any]) -> dict[str, Any]:
    total_ips = len(records)
    total_conn = sum(r.connections for r in records)
    by_cat: dict[str, list[IpRecord]] = collections.defaultdict(list)
    for r in records:
        by_cat[r.category].append(r)
    categories = []
    for key in CATEGORY_ORDER:
        items = by_cat.get(key, [])
        categories.append({
            "key": key,
            "name": CATEGORY_LABELS.get(key, key),
            "ips": len(items),
            "connections": sum(x.connections for x in items),
            "ip_share": (len(items) / total_ips) if total_ips else 0,
            "conn_share": (sum(x.connections for x in items) / total_conn) if total_conn else 0,
        })
    countries: dict[str, dict[str, Any]] = {}
    for r in records:
        cc = r.country_code or "??"
        d = countries.setdefault(cc, {"cc": cc, "ips": 0, "connections": 0})
        d["ips"] += 1
        d["connections"] += r.connections
    country_list = sorted(countries.values(), key=lambda x: -x["connections"])
    for d in country_list:
        d["name"] = COUNTRY_NAMES_RU.get(d["cc"], d["cc"])
        d["ip_share"] = d["ips"] / total_ips if total_ips else 0
        d["conn_share"] = d["connections"] / total_conn if total_conn else 0
    asn_map: dict[str, dict[str, Any]] = {}
    for r in records:
        if not r.asn and not r.asn_name:
            continue
        key = r.asn or r.asn_name
        d = asn_map.setdefault(key, {"asn": r.asn, "name": r.asn_name, "ips": 0, "connections": 0})
        d["ips"] += 1
        d["connections"] += r.connections
        if not d["name"] and r.asn_name:
            d["name"] = r.asn_name
    asn_list = sorted(asn_map.values(), key=lambda x: -x["connections"])
    return {
        "total_ips": total_ips,
        "total_connections": total_conn,
        "categories": categories,
        "countries": country_list,
        "asns": asn_list,
        "legit": sorted(by_cat.get("legit", []), key=lambda r: (-r.connections, r.ip)),
        "suspicious": sorted(by_cat.get("suspicious", []), key=lambda r: (-r.connections, r.ip)),
        "scanners": sorted(by_cat.get("scanner", []), key=lambda r: (-r.connections, r.ip)),
        "by_category": by_cat,
        "meta": meta,
    }


# ---------------------------------------------------------------------------
# Диаграмма
# ---------------------------------------------------------------------------
def make_category_chart(stats: dict[str, Any], out_path: pathlib.Path) -> Optional[pathlib.Path]:
    if not PIL_AVAILABLE:
        return None
    cats = {c["key"]: c["connections"] for c in stats["categories"]}
    groups = [
        ("Легитимная почтовая инфраструктура", cats.get("legit", 0), "#548235"),
        ("Подозрительные (высокий риск)", cats.get("suspicious", 0), "#C00000"),
        ("Не подтверждено / не почтовые", cats.get("other", 0) + cats.get("unverified_noptr", 0) + cats.get("unverified_newdomain", 0), "#ED7D31"),
        ("Безвредные сканеры", cats.get("scanner", 0), "#7F7F7F"),
    ]
    groups = [g for g in groups if g[1] > 0]
    total = sum(g[1] for g in groups)
    if total <= 0 or len(groups) < 2:
        return None
    font_candidates = [
        r"C:\Windows\Fonts\arial.ttf",
        r"C:\Windows\Fonts\segoeui.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/System/Library/Fonts/Supplemental/Arial.ttf",
        "/Library/Fonts/Arial.ttf",
    ]
    bold_candidates = [
        r"C:\Windows\Fonts\arialbd.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
        "/System/Library/Fonts/Supplemental/Arial Bold.ttf",
    ]
    font_path = next((p for p in font_candidates if pathlib.Path(p).exists()), None)
    bold_path = next((p for p in bold_candidates if pathlib.Path(p).exists()), font_path)
    if not font_path:
        return None
    try:
        scale = 2
        width, height = 1300, 620
        img = Image.new("RGB", (width * scale, height * scale), "white")
        draw = ImageDraw.Draw(img)
        f_title = ImageFont.truetype(bold_path, 40 * scale)
        f_leg = ImageFont.truetype(font_path, 30 * scale)
        f_leg_b = ImageFont.truetype(bold_path, 30 * scale)
        f_center = ImageFont.truetype(bold_path, 42 * scale)
        f_center_small = ImageFont.truetype(font_path, 26 * scale)
        draw.text((50 * scale, 25 * scale),
                  f"Распределение {fmt_int(total)} {connections_word(total)} по категориям",
                  font=f_title, fill="#222222")
        cx, cy = 330 * scale, 350 * scale
        r_out, r_in = 230 * scale, 130 * scale
        bbox = [cx - r_out, cy - r_out, cx + r_out, cy + r_out]
        start = -90
        for _, val, color in groups:
            extent = 360 * val / total
            draw.pieslice(bbox, start, start + extent, fill=color)
            start += extent
        draw.ellipse([cx - r_in, cy - r_in, cx + r_in, cy + r_in], fill="white")
        t1 = fmt_int(total)
        t2 = connections_word(total)
        w1 = draw.textlength(t1, font=f_center)
        draw.text((cx - w1 / 2, cy - 42 * scale), t1, font=f_center, fill="#222222")
        w2 = draw.textlength(t2, font=f_center_small)
        draw.text((cx - w2 / 2, cy + 8 * scale), t2, font=f_center_small, fill="#555555")
        x, y = 640 * scale, 210 * scale
        for name, val, color in groups:
            draw.rectangle([x, y + 6 * scale, x + 34 * scale, y + 40 * scale], fill=color)
            draw.text((x + 50 * scale, y), name, font=f_leg, fill="#222222")
            p = f"{val / total * 100:.1f}%  ({fmt_int(val)})"
            draw.text((x + 50 * scale, y + 40 * scale), p, font=f_leg_b, fill="#555555")
            y += 95 * scale
        img = img.resize((width, height), Image.LANCZOS)
        img.save(out_path)
        return out_path
    except Exception as exc:
        LOG.warning("Не удалось построить диаграмму: %s", exc)
        return None


# ---------------------------------------------------------------------------
# DOCX
# ---------------------------------------------------------------------------
def _shade(cell, fill: str) -> None:
    tcPr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), fill)
    tcPr.append(shd)


def _cell_margins(cell, top=40, start=70, bottom=40, end=70) -> None:
    tcPr = cell._tc.get_or_add_tcPr()
    tcMar = tcPr.find(qn("w:tcMar"))
    if tcMar is None:
        tcMar = OxmlElement("w:tcMar")
        tcPr.append(tcMar)
    for tag, val in (("w:top", top), ("w:start", start), ("w:bottom", bottom), ("w:end", end)):
        node = tcMar.find(qn(tag))
        if node is None:
            node = OxmlElement(tag)
            tcMar.append(node)
        node.set(qn("w:w"), str(val))
        node.set(qn("w:type"), "dxa")


def _repeat_header(row) -> None:
    trPr = row._tr.get_or_add_trPr()
    el = OxmlElement("w:tblHeader")
    el.set(qn("w:val"), "true")
    trPr.append(el)


def _set_widths(table, widths: list[float]) -> None:
    table.autofit = False
    for row in table.rows:
        for i, w in enumerate(widths):
            row.cells[i].width = Cm(w)


def add_table(doc, headers, data, widths, font_size=8.5, header_fill="1F4E79",
              align_right=None, bold_first_col=False, row_fills=None) -> None:
    if not headers:
        return
    table = doc.add_table(rows=1, cols=len(headers))
    table.style = "Table Grid"
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    hdr = table.rows[0]
    _repeat_header(hdr)
    for i, h in enumerate(headers):
        c = hdr.cells[i]
        c.text = ""
        p = c.paragraphs[0]
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.space_after = Pt(0)
        run = p.add_run(str(h))
        run.bold = True
        run.font.size = Pt(font_size)
        run.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)
        _shade(c, header_fill)
        _cell_margins(c)
    align_right = align_right or []
    for ridx, rowdata in enumerate(data):
        row = table.add_row()
        for i, val in enumerate(rowdata):
            c = row.cells[i]
            c.text = ""
            p = c.paragraphs[0]
            p.paragraph_format.space_after = Pt(0)
            if i in align_right:
                p.alignment = WD_ALIGN_PARAGRAPH.RIGHT
            run = p.add_run(str(val))
            run.font.size = Pt(font_size)
            if bold_first_col and i == 0:
                run.bold = True
            _cell_margins(c)
            if row_fills and row_fills[ridx] and i == 0:
                _shade(c, row_fills[ridx])
            elif ridx % 2 == 1:
                _shade(c, "F2F2F2")
    _set_widths(table, widths)


def caption(doc, text: str) -> None:
    p = doc.add_paragraph(text)
    p.paragraph_format.space_before = Pt(2)
    p.paragraph_format.space_after = Pt(7)
    for run in p.runs:
        run.italic = True
        run.font.size = Pt(8.5)
        run.font.color.rgb = RGBColor(0x59, 0x59, 0x59)


def add_hyperlink(paragraph, text: str, url: str) -> None:
    part = paragraph.part
    r_id = part.relate_to(url, "http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink", is_external=True)
    hyperlink = OxmlElement("w:hyperlink")
    hyperlink.set(qn("r:id"), r_id)
    new_run = OxmlElement("w:r")
    rPr = OxmlElement("w:rPr")
    color = OxmlElement("w:color")
    color.set(qn("w:val"), "0563C1")
    rPr.append(color)
    underline = OxmlElement("w:u")
    underline.set(qn("w:val"), "single")
    rPr.append(underline)
    new_run.append(rPr)
    t = OxmlElement("w:t")
    t.text = text
    t.set(qn("xml:space"), "preserve")
    new_run.append(t)
    hyperlink.append(new_run)
    paragraph._p.append(hyperlink)


def _field(paragraph, instruction: str) -> None:
    run = paragraph.add_run()
    fld1 = OxmlElement("w:fldChar")
    fld1.set(qn("w:fldCharType"), "begin")
    instr = OxmlElement("w:instrText")
    instr.set(qn("xml:space"), "preserve")
    instr.text = instruction
    fld2 = OxmlElement("w:fldChar")
    fld2.set(qn("w:fldCharType"), "end")
    run._r.append(fld1)
    run._r.append(instr)
    run._r.append(fld2)


def short_text(text: str, limit: int = 110) -> str:
    text = text or ""
    if len(text) <= limit:
        return text
    return text[:limit - 1].rstrip() + "…"


def provider_groups(records: list[IpRecord]) -> list[tuple[str, int, int]]:
    groups = []
    for name, domains in PROVIDER_GROUPS:
        xs = [r for r in records if r.category == "legit" and r.ptr_domain in domains]
        if xs:
            groups.append((name, len(xs), sum(x.connections for x in xs)))
    return groups


def _country_stats_for(records: list[IpRecord], total_conn: int) -> list[dict[str, Any]]:
    d: dict[str, dict[str, Any]] = {}
    for r in records:
        cc = r.country_code or "??"
        item = d.setdefault(cc, {"cc": cc, "ips": 0, "connections": 0})
        item["ips"] += 1
        item["connections"] += r.connections
    result = sorted(d.values(), key=lambda x: -x["connections"])
    for item in result:
        item["name"] = COUNTRY_NAMES_RU.get(item["cc"], item["cc"])
        item["conn_share"] = item["connections"] / total_conn if total_conn else 0
    return result


def cls_top5_share(legit: list[IpRecord], total_conn: int) -> float:
    if not total_conn:
        return 0
    return sum(r.connections for r in legit[:5]) / total_conn


def _suspicious_sentence(suspicious: list[IpRecord]) -> str:
    if not suspicious:
        return " Явно подозрительных адресов не выявлено."
    top = suspicious[:3]
    parts = []
    for r in top:
        dom = r.ptr_domain or r.ptr or "нет PTR"
        parts.append(f"{r.ip} ({fmt_int(r.connections)}, {dom})")
    return " Крупнейшие: " + ", ".join(parts) + ". " + (short_text(top[0].reason, 160) + ".")


def build_docx(out_path: pathlib.Path, stats: dict[str, Any], config: dict[str, Any], chart_path: Optional[pathlib.Path]) -> None:
    if not DOCX_AVAILABLE:
        raise RuntimeError("python-docx не установлен")
    records: list[IpRecord] = stats["records"]
    total_ips = stats["total_ips"]
    total_conn = stats["total_connections"]
    legit: list[IpRecord] = stats["legit"]
    suspicious: list[IpRecord] = stats["suspicious"]
    scanners: list[IpRecord] = stats["scanners"]
    by_cat: dict[str, list[IpRecord]] = stats["by_category"]
    cats = {c["key"]: c for c in stats["categories"]}
    input_name = config["input_name"]
    date_str = config["date"]
    unconfirmed = total_ips - cats["legit"]["ips"] - cats["suspicious"]["ips"]
    unconfirmed_conn = total_conn - cats["legit"]["connections"] - cats["suspicious"]["connections"]

    doc = Document()
    sec = doc.sections[0]
    sec.page_width = Cm(21.0)
    sec.page_height = Cm(29.7)
    sec.left_margin = Cm(1.8)
    sec.right_margin = Cm(1.8)
    sec.top_margin = Cm(1.8)
    sec.bottom_margin = Cm(1.7)
    sec.header_distance = Cm(0.8)
    sec.footer_distance = Cm(0.8)

    normal = doc.styles["Normal"]
    normal.font.name = "Calibri"
    normal.font.size = Pt(10.5)
    normal.element.rPr.rFonts.set(qn("w:eastAsia"), "Calibri")
    normal.paragraph_format.space_after = Pt(4)
    normal.paragraph_format.line_spacing = 1.08
    for name, size, color, before, after in [
        ("Title", 24, "1F3864", 0, 4),
        ("Heading 1", 14, "1F4E79", 14, 6),
        ("Heading 2", 11.5, "2E75B6", 10, 4),
    ]:
        st = doc.styles[name]
        st.font.name = "Calibri"
        st.font.size = Pt(size)
        st.font.bold = True
        st.font.color.rgb = RGBColor.from_string(color)
        st.paragraph_format.space_before = Pt(before)
        st.paragraph_format.space_after = Pt(after)
        st.paragraph_format.keep_with_next = True

    hp = sec.header.paragraphs[0]
    hp.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    hr = hp.add_run(f"Отчёт о геолокации IP-адресов · {date_str}")
    hr.font.size = Pt(8)
    hr.font.color.rgb = RGBColor(0x7F, 0x7F, 0x7F)
    fp = sec.footer.paragraphs[0]
    fp.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = fp.add_run("Страница ")
    r.font.size = Pt(8)
    r.font.color.rgb = RGBColor(0x7F, 0x7F, 0x7F)
    _field(fp, "PAGE")
    r = fp.add_run(" из ")
    r.font.size = Pt(8)
    r.font.color.rgb = RGBColor(0x7F, 0x7F, 0x7F)
    _field(fp, "NUMPAGES")
    for r in fp.runs:
        r.font.size = Pt(8)
        r.font.color.rgb = RGBColor(0x7F, 0x7F, 0x7F)

    p = doc.add_paragraph("ОТЧЁТ О ГЕОЛОКАЦИИ И КЛАССИФИКАЦИИ IP-АДРЕСОВ", style="Title")
    p.paragraph_format.space_before = Pt(6)
    p = doc.add_paragraph()
    r = p.add_run(f"Анализ подключений к почтовому серверу по файлу {input_name}")
    r.font.size = Pt(14)
    r.bold = True
    r.font.color.rgb = RGBColor(0x2E, 0x75, 0xB6)
    p.paragraph_format.space_after = Pt(2)
    p = doc.add_paragraph(
        f"Дата среза: {date_str}  ·  Источник: {input_name}  ·  "
        f"{fmt_int(total_ips)} уникальных {ip_word(total_ips)}  ·  {fmt_int(total_conn)} {connections_word(total_conn)}"
    )
    for r in p.runs:
        r.font.size = Pt(9.5)
        r.font.color.rgb = RGBColor(0x59, 0x59, 0x59)

    # Главное
    box = doc.add_table(rows=1, cols=1)
    box.style = "Table Grid"
    box.alignment = WD_TABLE_ALIGNMENT.CENTER
    cell = box.rows[0].cells[0]
    _shade(cell, "EAF2F8")
    _cell_margins(cell, 100, 130, 100, 130)
    cell.text = ""
    p0 = cell.paragraphs[0]
    p0.paragraph_format.space_after = Pt(2)
    r = p0.add_run("Главное")
    r.bold = True
    r.font.size = Pt(11)
    r.font.color.rgb = RGBColor(0x1F, 0x4E, 0x79)
    p1 = cell.add_paragraph()
    r = p1.add_run("Легитимная почтовая инфраструктура: ")
    r.bold = True
    r = p1.add_run(
        f"{cats['legit']['ips']} {ip_word(cats['legit']['ips'])} ({pct(cats['legit']['ip_share'])}) и "
        f"{fmt_int(cats['legit']['connections'])} {connections_word(cats['legit']['connections'])} "
        f"({pct(cats['legit']['conn_share'])}). "
    )
    r.bold = True
    r.font.color.rgb = RGBColor(0x54, 0x82, 0x35)
    r = p1.add_run(
        f"Высокий риск: {cats['suspicious']['ips']} {ip_word(cats['suspicious']['ips'])}, "
        f"{fmt_int(cats['suspicious']['connections'])} {connections_word(cats['suspicious']['connections'])} "
        f"({pct(cats['suspicious']['conn_share'])})."
    )
    p2 = cell.add_paragraph()
    r = p2.add_run(
        "Требуют проверки или не являются почтовой инфраструктурой: "
        f"{unconfirmed} {ip_word(unconfirmed)}, {fmt_int(unconfirmed_conn)} "
        f"{connections_word(unconfirmed_conn)} ({pct(unconfirmed_conn / total_conn if total_conn else 0)}), "
        f"включая {cats['scanner']['ips']} {plural_ru(cats['scanner']['ips'], ('безвредный сканер', 'безвредных сканера', 'безвредных сканеров'))}."
    )

    # 1. Краткие выводы
    doc.add_heading("1. Краткие выводы", level=1)
    top_country = stats["countries"][0] if stats["countries"] else None
    legit_countries = _country_stats_for(legit, total_conn)
    top_legit_country = legit_countries[0] if legit_countries else None
    top_other_legit = [c for c in legit_countries if not top_legit_country or c["cc"] != top_legit_country["cc"]][:5]
    top5_legit = cls_top5_share(legit, total_conn)
    bullets = [
        ("Объём данных. ", f"В файле {fmt_int(total_ips)} уникальных {ip_word(total_ips)}; суммарно "
         f"{fmt_int(total_conn)} {connections_word(total_conn)}. {len(stats['countries'])} "
         f"{plural_ru(len(stats['countries']), ('страна', 'страны', 'стран'))}, "
         f"{len(stats['asns'])} {plural_ru(len(stats['asns']), ('автономная система', 'автономные системы', 'автономных систем'))} (AS)."),
        ("Легитимные отправители. ", f"{cats['legit']['ips']} {ip_word(cats['legit']['ips'])} "
         f"({pct(cats['legit']['ip_share'])}; {fmt_int(cats['legit']['connections'])} "
         f"{connections_word(cats['legit']['connections'])}, {pct(cats['legit']['conn_share'])}). "
         "Это адреса с подтверждённым PTR/FCrDNS, принадлежащие известным почтовым провайдерам, "
         "государственным органам, крупным компаниям и сервисам рассылок."),
        ("Высокий риск. ", f"{cats['suspicious']['ips']} {ip_word(cats['suspicious']['ips'])} "
         f"({fmt_int(cats['suspicious']['connections'])} {connections_word(cats['suspicious']['connections'])}, "
         f"{pct(cats['suspicious']['conn_share'])})." + _suspicious_sentence(suspicious)),
        ("Не подтверждено. ", f"{unconfirmed} {ip_word(unconfirmed)} ({fmt_int(unconfirmed_conn)} "
         f"{connections_word(unconfirmed_conn)}, {pct(unconfirmed_conn / total_conn if total_conn else 0)}) "
         f"не подтверждены как почтовые отправители: {cats['unverified_noptr']['ips']} без PTR, "
         f"{cats['unverified_newdomain']['ips']} с новыми доменами, {cats['other']['ips']} абонентских/облачных/непочтовых, "
         f"{cats['scanner']['ips']} безвредных сканеров."),
    ]
    if top_country:
        ext = "; ".join(f"{c['name']} ({fmt_int(c['connections'])})" for c in top_other_legit)
        bullets.append((
            "География. ",
            f"Наибольшая доля — {top_country['name']} ({pct(top_country['conn_share'])} всех подключений; "
            f"{pct(top_legit_country['conn_share'] if top_legit_country else 0)} легитимных). "
            + (f"Внешние легитимные потоки: {ext}. " if ext else "")
            + "Для облачных/anycast-сетей страна может отражать выходной узел, а не место сервера."
        ))
    if top5_legit:
        bullets.append(("Концентрация. ", f"Топ-5 легитимных адресов дают {pct(top5_legit)} всех подключений."))
    for lead, text in bullets:
        p = doc.add_paragraph(style="List Bullet")
        r = p.add_run(lead)
        r.bold = True
        p.add_run(text)
        p.paragraph_format.space_after = Pt(3)

    p = doc.add_paragraph()
    r = p.add_run("Рекомендация: ")
    r.bold = True
    p.add_run(
        f"{cats['legit']['ips']} легитимных {ip_word(cats['legit']['ips'])} можно внести в белый список как почтовую инфраструктуру; "
        f"{cats['suspicious']['ips']} подозрительных — блокировать или поместить в карантин; "
        f"{unconfirmed} неподтверждённых — не включать в белый список до проверки. "
        "Для сервисов массовых рассылок белый список по IP не отменяет проверку SPF/DKIM/DMARC и репутации."
    )

    # 2. Методика
    doc.add_heading("2. Исходные данные и методика", level=1)
    doc.add_paragraph(
        f"Исходный файл {input_name} содержит строки вида «количество подключений — IP-адрес». "
        f"Разобрано {fmt_int(total_ips)} {ip_word(total_ips)}; сумма значений равна {fmt_int(total_conn)}. "
        "Значение — число подключений, а не число писем и не число неудачных аутентификаций."
    )
    doc.add_paragraph("Порядок обработки:")
    steps = [
        "PTR и FCrDNS для всех адресов; для ASN, страны и организации — Team Cymru DNS.",
        "Геолокация: GeoJS (страна, регион, город, координаты); при недоступности — только DNS-данные.",
        "Возраст доменов по RDAP (если доступен HTTP); проверка веб-заглушек для новых доменов с высоким объёмом.",
        "Дополнительные признаки: Fail2Ban CSV (если передан), DNSBL (если включён), принадлежность диапазонов сканерам.",
        "Классификация по совокупности признаков; для сервисов рассылок приоритет у PTR + FCrDNS, для спорных — у возраста домена, наличия сайта, репутационных списков и локальных банов.",
    ]
    for s in steps:
        p = doc.add_paragraph(s, style="List Number")
        p.paragraph_format.space_after = Pt(2)

    doc.add_heading("Критерии отнесения к категориям", level=2)
    criteria = [
        ("Легитимная почтовая инфраструктура", "PTR указывает на почтовый сервис/компанию; FCrDNS подтверждён (или общий PTR известного MX-кластера); ASN соответствует организации; нет негативных признаков."),
        ("Подозрительные (высокий риск)", "Новый домен + высокий объём; PTR не подтверждается при высоком объёме; Fail2Ban-баны; включение в сильные DNSBL; веб-заглушка усиливает признак."),
        ("Не подтверждено (нет PTR)", "Обратная запись отсутствует; по IP нельзя установить владельца почтового сервиса."),
        ("Не подтверждено (новый домен)", "PTR и FCrDNS формально есть, но домен зарегистрирован незадолго до среза."),
        ("Абонентские/облачные/не почтовые", "PTR указывает на динамический адрес провайдера, VPN/хостинг, облачную ВМ или веб-сайт; либо PTR не подтверждён при небольшом объёме."),
        ("Сканеры (безвредные)", "Адрес принадлежит исследовательскому или коммерческому интернет-сканеру (Censys, Shadowserver, Stretchoid, SecuritySpace, Modat, Internet Census, Virginia Tech и др.)."),
    ]
    add_table(doc, ["Категория", "Критерий"], criteria, [5.2, 11.8], font_size=8.8, bold_first_col=True)
    caption(doc, "Таблица 1. Правила классификации IP-адресов.")

    doc.add_heading("Ограничения", level=2)
    lim = [
        "Геолокация по IP отражает регистрацию/маршрутизацию сети, а не физическое место сервера. Для облачных площадок страна и город могут быть anycast/CDN-выходом.",
        "PTR может установить владелец домена; FCrDNS снижает риск подделки, но не доказывает добросовестность. Особенно это касается сервисов массовых рассылок.",
        "Число подключений не равно числу спам-писем: легитимный государственный или торговый шлюз может давать тысячи подключений.",
        "Репутационные отметки и возраст домена — на дату проверки; внешние источники могли обновиться позже.",
        "Если HTTP-источники (GeoJS/RDAP) недоступны, отчёт строится на DNS-данных: город и возраст доменов могут отсутствовать.",
    ]
    for s in lim:
        p = doc.add_paragraph(s, style="List Bullet")
        p.paragraph_format.space_after = Pt(2)

    # 3. Геолокация
    doc.add_heading("3. Геолокация", level=1)
    doc.add_heading("Распределение по категориям", level=2)
    if chart_path and chart_path.exists():
        doc.add_picture(str(chart_path), width=Cm(16.8))
        doc.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER
        caption(doc, f"Рисунок 1. Доли подключений по категориям (всего {fmt_int(total_conn)}).")
    else:
        doc.add_paragraph("Диаграмма не построена (нет Pillow или данных для неё). Сводка — в таблице 1 и разделе 1.")

    doc.add_heading("Страны", level=2)
    top_countries = stats["countries"][:10]
    data = []
    for c in top_countries:
        data.append((c["name"], c["cc"], fmt_int(c["ips"]), fmt_int(c["connections"]), pct(c["conn_share"])))
    rest_ips = total_ips - sum(c["ips"] for c in top_countries)
    rest_conn = total_conn - sum(c["connections"] for c in top_countries)
    rest_countries = max(0, len(stats["countries"]) - len(top_countries))
    if rest_ips or rest_conn:
        data.append((f"Прочие {rest_countries} " + plural_ru(rest_countries, ("страна", "страны", "стран")), "—",
                     fmt_int(rest_ips), fmt_int(rest_conn), pct(rest_conn / total_conn if total_conn else 0)))
    add_table(doc, ["Страна", "Код", "IP", "Подключений", "Доля"], data, [5.0, 1.7, 1.8, 3.0, 2.2],
              font_size=9, align_right=[2, 3, 4])
    caption(doc, "Таблица 2. Топ-10 стран по числу подключений (все IP-адреса).")

    if top_country and top_legit_country:
        ext = "; ".join(f"{c['name']} ({fmt_int(c['connections'])})" for c in top_other_legit)
        doc.add_paragraph(
            f"Всего в выборке {len(stats['countries'])} {plural_ru(len(stats['countries']), ('страна', 'страны', 'стран'))}. "
            f"Доля {top_country['name']} — {pct(top_country['conn_share'])} всех подключений; "
            f"в легитимном сегменте — {pct(top_legit_country['conn_share'])}. "
            + (f"Внешние легитимные потоки: {ext}. " if ext else "")
        )
    city_count = sum(1 for r in records if r.city)
    doc.add_paragraph(
        f"Город определён для {city_count} из {total_ips} {ip_word(total_ips)}. "
        "Это преимущественно облачные/anycast-узлы, поэтому город нельзя использовать как точное место отправителя."
    )

    doc.add_heading("Автономные системы", level=2)
    asn_data = [(str(a["asn"]), a["name"], fmt_int(a["ips"]), fmt_int(a["connections"])) for a in stats["asns"][:10]]
    add_table(doc, ["ASN", "Организация", "IP", "Подключений"], asn_data, [1.7, 10.2, 1.6, 2.3],
              font_size=8.7, align_right=[2, 3])
    caption(doc, "Таблица 3. Топ-10 AS по числу подключений.")

    # 4. Легитимные
    doc.add_heading("4. Легитимные IP-адреса", level=1)
    doc.add_paragraph(
        f"К легитимной почтовой инфраструктуре отнесены {cats['legit']['ips']} {ip_word(cats['legit']['ips'])} "
        f"({fmt_int(cats['legit']['connections'])} {connections_word(cats['legit']['connections'])}). "
        "Это адреса с подтверждённым PTR/FCrDNS, принадлежащие известным почтовым провайдерам, государственным органам, "
        "крупным компаниям и легитимным сервисам рассылок. Полный перечень — в файле legit_ips.txt и на листе «Легитимные» в Excel."
    )
    doc.add_heading("Крупнейшие легитимные отправители", level=2)
    top_legit = legit[:15]
    data = [(x.ip, fmt_int(x.connections), x.ptr, x.asn_name) for x in top_legit]
    add_table(doc, ["IP-адрес", "Подключений", "PTR", "ASN / организация"], data, [3.2, 1.6, 5.0, 7.2],
              font_size=8.2, align_right=[1])
    caption(doc, "Таблица 4. Топ-15 легитимных IP-адресов по числу подключений.")

    pg = provider_groups(legit)
    if pg:
        doc.add_heading("Публичные почтовые провайдеры", level=2)
        pg_data = [(name, fmt_int(n), fmt_int(c)) for name, n, c in pg]
        add_table(doc, ["Провайдер", "IP", "Подключений"], pg_data, [11.0, 2.0, 2.8],
                  font_size=9, align_right=[1, 2])
        caption(doc, "Таблица 5. Публичные почтовые провайдеры в легитимном сегменте.")
    doc.add_paragraph(
        "Для сервисов массовых рассылок (DashaMail, Sendsay, Devino, Rapidmail, Timeweb, Mailrum и аналогичных) "
        "белый список по IP подтверждает инфраструктуру, но не гарантирует добросовестность каждого клиента: "
        "письма следует проверять по SPF/DKIM/DMARC и репутации домена."
    )

    # 5. Подозрительные
    doc.add_heading("5. Подозрительные IP-адреса (высокий риск)", level=1)
    doc.add_paragraph(
        f"Выявлено {cats['suspicious']['ips']} {ip_word(cats['suspicious']['ips'])} "
        f"({fmt_int(cats['suspicious']['connections'])} {connections_word(cats['suspicious']['connections'])}, "
        f"{pct(cats['suspicious']['conn_share'])}). Полный перечень — в файле suspicious_ips.txt и на листе «Подозрительные» в Excel."
    )
    if suspicious:
        sdata = [
            (x.ip, fmt_int(x.connections), x.country_code, x.ptr or "—", short_text(x.reason, 90))
            for x in suspicious[:30]
        ]
        add_table(doc, ["IP-адрес", "Подкл.", "Страна", "PTR", "Признак"], sdata, [3.0, 1.2, 1.2, 3.9, 7.7],
                  font_size=8.0, align_right=[1])
        caption(doc, "Таблица 6. Подозрительные IP-адреса.")
        doc.add_heading("Обоснование", level=2)
        for x in suspicious[:20]:
            p = doc.add_paragraph(style="List Bullet")
            r = p.add_run(f"{x.ip} ({fmt_int(x.connections)} {connections_word(x.connections)}): ")
            r.bold = True
            p.add_run(x.reason + ".")
            p.paragraph_format.space_after = Pt(3)
        if len(suspicious) > 20:
            doc.add_paragraph(f"Показаны первые 20 из {len(suspicious)} адресов; полный список — в Excel.")
    else:
        doc.add_paragraph("Подозрительных адресов по текущим критериям не выявлено.")

    # 6. Требующие проверки
    doc.add_heading("6. IP-адреса, требующие проверки", level=1)
    doc.add_paragraph(
        f"{unconfirmed} {ip_word(unconfirmed)} ({fmt_int(unconfirmed_conn)} "
        f"{connections_word(unconfirmed_conn)}, {pct(unconfirmed_conn / total_conn if total_conn else 0)}) "
        "не отнесены к легитимной почтовой инфраструктуре и не признаны явно злонамеренными. "
        "Их не следует включать в белый список без дополнительной проверки."
    )
    unc_data = [
        ("Без PTR", fmt_int(cats["unverified_noptr"]["ips"]), fmt_int(cats["unverified_noptr"]["connections"]), pct(cats["unverified_noptr"]["conn_share"])),
        ("Новый домен", fmt_int(cats["unverified_newdomain"]["ips"]), fmt_int(cats["unverified_newdomain"]["connections"]), pct(cats["unverified_newdomain"]["conn_share"])),
        ("Абонентские/облачные/непочтовые", fmt_int(cats["other"]["ips"]), fmt_int(cats["other"]["connections"]), pct(cats["other"]["conn_share"])),
        ("Безвредные сканеры", fmt_int(cats["scanner"]["ips"]), fmt_int(cats["scanner"]["connections"]), pct(cats["scanner"]["conn_share"])),
    ]
    add_table(doc, ["Подкатегория", "IP", "Подключений", "Доля"], unc_data, [8.0, 1.8, 2.6, 2.2],
              font_size=9, align_right=[1, 2, 3])
    caption(doc, "Таблица 7. Состав неподтверждённой группы.")

    noptr = sorted(by_cat.get("unverified_noptr", []), key=lambda r: (-r.connections, r.ip))
    if noptr:
        doc.add_heading("Без PTR: крупнейшие адреса", level=2)
        ndata = [(x.ip, fmt_int(x.connections), x.asn_name, x.country_code) for x in noptr[:12]]
        add_table(doc, ["IP-адрес", "Подключений", "ASN / организация", "Страна"], ndata, [3.4, 1.8, 9.6, 1.8],
                  font_size=8.4, align_right=[1])
        caption(doc, "Таблица 8. Топ-12 адресов без PTR.")
    newdom = sorted(by_cat.get("unverified_newdomain", []), key=lambda r: (-r.connections, r.ip))
    if newdom:
        doc.add_heading("Новые домены", level=2)
        ndata = [(x.ip, fmt_int(x.connections), x.ptr_domain, x.domain_registered or "—") for x in newdom[:20]]
        add_table(doc, ["IP-адрес", "Подключений", "Домен", "Регистрация"], ndata, [3.4, 1.8, 7.4, 3.4],
                  font_size=8.4, align_right=[1])
        caption(doc, "Таблица 9. Адреса с новыми доменами.")
    other = sorted(by_cat.get("other", []), key=lambda r: (-r.connections, r.ip))
    if other:
        doc.add_paragraph(
            "Абонентские/облачные/непочтовые адреса (PTR указывает на динамику, хостинг, облако или веб-сайт): "
            + ", ".join(f"{x.ip} ({fmt_int(x.connections)})" for x in other[:8])
            + (". Полный список — в Excel." if len(other) > 8 else ".")
        )
    if scanners:
        doc.add_heading("Безвредные сканеры", level=2)
        scdata = [(x.ip, fmt_int(x.connections), x.asn_name, x.reason) for x in scanners[:30]]
        add_table(doc, ["IP-адрес", "Подкл.", "ASN / организация", "Тип"], scdata, [3.2, 1.2, 5.4, 7.2],
                  font_size=8.0, align_right=[1])
        caption(doc, "Таблица 10. Исследовательские и коммерческие сканеры.")
        doc.add_paragraph("Сканеры не являются злонамеренными, но не должны попадать в белый список SMTP: их подключения — проверка доступности сервиса, а не доставка почты.")

    # 7. Рекомендации
    doc.add_heading("7. Выводы и рекомендации", level=1)
    recs = [
        f"Внести {cats['legit']['ips']} легитимных {ip_word(cats['legit']['ips'])} в белый список почтовой инфраструктуры (файл legit_ips.txt, лист «Легитимные»). Для писем с этих адресов сохранять проверки SPF/DKIM/DMARC и контентную фильтрацию.",
        f"Заблокировать или поместить в карантин {cats['suspicious']['ips']} подозрительных {ip_word(cats['suspicious']['ips'])}. Для высокообъёмных адресов — проверить журналы SMTP, объём и содержание писем; при отсутствии деловой необходимости блокировать на периметре.",
        f"Не включать в белый список {unconfirmed} неподтверждённых адресов: требуется аутентификация отправителя, rate-limit и, при необходимости, ручная проверка PTR/SPF/репутации.",
        "Настроить обязательную проверку FCrDNS и отбрасывать/помечать соединения с отсутствующей или несовпадающей PTR-записью, если это позволяет почтовая политика.",
        "Ввести алерт на новые высокообъёмные отправители: домен моложе 30–180 дней, число подключений выше порога, отсутствие A-записи PTR или несоответствие ASN/PTR.",
        "Для сервисов массовых рассылок использовать инфраструктурный белый список только как дополнение к репутации домена и проверке аутентификации; отслеживать жалобы на спам.",
        "Повторять отчёт регулярно и сравнивать с предыдущим срезом: появление новых доменов и рост подключений — ранний признак компрометации или новой спам-кампании.",
    ]
    for i, s in enumerate(recs, 1):
        p = doc.add_paragraph()
        p.paragraph_format.left_indent = Cm(0.65)
        p.paragraph_format.first_line_indent = Cm(-0.65)
        p.paragraph_format.space_after = Pt(3)
        r = p.add_run(f"{i}. ")
        r.bold = True
        p.add_run(s)

    # 8. Источники
    doc.add_heading("8. Источники и дата проверки", level=1)
    doc.add_paragraph(f"Все сетевые проверки выполнены {date_str}. Использованные источники:")
    sources = [
        ("PTR/FCrDNS — системный DNS", ""),
        ("Team Cymru — IP to ASN mapping", "https://www.team-cymru.com/ip-asn-mapping"),
    ]
    if config.get("geojs_used"):
        sources.append(("GeoJS — геолокация и ASN", "https://get.geojs.io/"))
    if config.get("rdap_used"):
        sources.append(("RDAP — регистрация доменов", "https://rdap.org/"))
    if config.get("fail2ban_used"):
        sources.append((f"Локальный журнал Fail2Ban: {config.get('fail2ban_name', '')}", ""))
    if config.get("dnsbl_used"):
        sources.append(("DNSBL: Spamhaus ZEN, SpamCop, Barracuda, UCEPROTECT L1", "https://www.spamhaus.org/"))
    if config.get("web_used"):
        sources.append(("Проверка главных страниц доменов на веб-заглушки", ""))
    for label, url in sources:
        p = doc.add_paragraph(style="List Bullet")
        p.paragraph_format.space_after = Pt(1)
        p.add_run(label + (": " if url else ""))
        if url:
            add_hyperlink(p, url, url)
        for r in p.runs:
            r.font.size = Pt(8.5)

    doc.add_heading("Приложение. Полный перечень", level=1)
    doc.add_paragraph(
        "Полная таблица всех IP-адресов с геолокацией, ASN, PTR, FCrDNS, возрастом домена, категорией и обоснованием — "
        "в файле «Геолокация_IP.xlsx» (листы «Сводка», «Все IP», «Легитимные», «Подозрительные», «Требуют проверки», «Сканеры»)."
    )
    doc.add_paragraph("Файлы для практического использования:")
    for s in [
        "legit_ips.txt — легитимные IP-адреса, по одному в строке, отсортированы по числу подключений;",
        "suspicious_ips.txt — подозрительные IP-адреса;",
        "not_legit_ips.txt — IP-адреса вне легитимного списка с категорией и числом подключений;",
        "all_ips.csv — полная обогащённая таблица для Excel/импорта.",
    ]:
        p = doc.add_paragraph(s, style="List Bullet")
        p.paragraph_format.space_after = Pt(1)

    doc.core_properties.title = "Отчёт о геолокации и классификации IP-адресов"
    doc.core_properties.subject = f"Подключения к почтовому серверу, {input_name}"
    doc.core_properties.author = APP_NAME
    doc.core_properties.comments = f"Дата среза {date_str}; {APP_NAME} {VERSION}"
    doc.save(out_path)


# ---------------------------------------------------------------------------
# XLSX
# ---------------------------------------------------------------------------
def build_xlsx(out_path: pathlib.Path, stats: dict[str, Any], config: dict[str, Any]) -> None:
    if not XLSX_AVAILABLE:
        raise RuntimeError("openpyxl не установлен")
    records: list[IpRecord] = stats["records"]
    total_ips = stats["total_ips"]
    total_conn = stats["total_connections"]
    cats = {c["key"]: c for c in stats["categories"]}
    wb = Workbook()
    ws = wb.active
    ws.title = "Сводка"
    ws.sheet_view.showGridLines = False
    hdr_fill = PatternFill("solid", fgColor="1F4E79")
    hdr_font = Font(name="Calibri", size=10, bold=True, color="FFFFFF")
    title_font = Font(name="Calibri", size=16, bold=True, color="1F3864")
    sub_font = Font(name="Calibri", size=9, color="595959")
    thin = Side(style="thin", color="D9E1F2")
    border = Border(left=thin, right=thin, top=thin, bottom=thin)

    def style_header(row: int, ncols: int) -> None:
        for c in range(1, ncols + 1):
            cell = ws.cell(row=row, column=c)
            cell.fill = hdr_fill
            cell.font = hdr_font
            cell.border = border
            cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)

    ws.merge_cells("A1:I1")
    ws["A1"] = "Геолокация и классификация IP-адресов по подключениям к почтовому серверу"
    ws["A1"].font = title_font
    ws["A1"].alignment = Alignment(vertical="center")
    ws.row_dimensions[1].height = 28
    ws.merge_cells("A2:I2")
    geo_sources = "GeoJS + Team Cymru" if config.get("geojs_used") else "DNS (Team Cymru)"
    ws["A2"] = (
        f"Источник: {config['input_name']}  ·  дата среза: {config['date']}  ·  "
        f"геолокация: {geo_sources}  ·  проверка: PTR + FCrDNS"
    )
    ws["A2"].font = sub_font

    ws["A4"] = "Показатель"
    ws["B4"] = "Значение"
    style_header(4, 2)
    kpis = [
        ("Уникальных IP-адресов", total_ips),
        ("Всего подключений", total_conn),
        ("Стран", len(stats["countries"])),
        ("Автономных систем (AS)", len(stats["asns"])),
    ]
    for i, (k, v) in enumerate(kpis, 1):
        c1 = ws.cell(row=4 + i, column=1, value=k)
        c2 = ws.cell(row=4 + i, column=2, value=v)
        c1.font = Font(name="Calibri", size=10)
        c2.font = Font(name="Calibri", size=11, bold=True)
        c1.border = border
        c2.border = border
        c2.alignment = Alignment(horizontal="right")
        c2.number_format = "#,##0"

    start = 10
    ws.cell(row=start - 1, column=1, value="Категории").font = Font(name="Calibri", size=12, bold=True, color="1F4E79")
    for j, h in enumerate(["Категория", "IP", "Доля IP", "Подключений", "Доля подключений"], 1):
        ws.cell(row=start, column=j, value=h)
    style_header(start, 5)
    for i, key in enumerate(CATEGORY_ORDER, 1):
        c = cats[key]
        vals = [CATEGORY_LABELS[key], c["ips"], c["ip_share"], c["connections"], c["conn_share"]]
        for j, v in enumerate(vals, 1):
            cell = ws.cell(row=start + i, column=j, value=v)
            cell.border = border
            cell.font = Font(name="Calibri", size=10)
            cell.number_format = "#,##0" if j in (2, 4) else ("0.00%" if j in (3, 5) else "General")
            if j == 1:
                cell.fill = PatternFill("solid", fgColor=CATEGORY_COLORS[key])
                cell.font = Font(name="Calibri", size=10, color=CATEGORY_FONT_COLORS[key], bold=True)
            if j > 1:
                cell.alignment = Alignment(horizontal="right")
    total_row = start + len(CATEGORY_ORDER) + 1
    ws.cell(row=total_row, column=1, value="ИТОГО").font = Font(bold=True)
    ws.cell(row=total_row, column=2, value=total_ips).font = Font(bold=True)
    ws.cell(row=total_row, column=3, value=1.0).number_format = "0.00%"
    ws.cell(row=total_row, column=4, value=total_conn).font = Font(bold=True)
    ws.cell(row=total_row, column=5, value=1.0).number_format = "0.00%"
    for j in range(1, 6):
        ws.cell(row=total_row, column=j).fill = PatternFill("solid", fgColor="D9E1F2")
        ws.cell(row=total_row, column=j).border = border

    countries_row = total_row + 4
    ws.cell(row=countries_row - 1, column=1, value="Топ-12 стран по числу подключений").font = Font(name="Calibri", size=12, bold=True, color="1F4E79")
    for j, h in enumerate(["Код", "Страна", "IP", "Подключений", "Доля"], 1):
        ws.cell(row=countries_row, column=j, value=h)
    style_header(countries_row, 5)
    for i, c in enumerate(stats["countries"][:12], 1):
        vals = [c["cc"], c["name"], c["ips"], c["connections"], c["conn_share"]]
        for j, v in enumerate(vals, 1):
            cell = ws.cell(row=countries_row + i, column=j, value=v)
            cell.border = border
            cell.font = Font(name="Calibri", size=10)
            if j in (3, 4):
                cell.number_format = "#,##0"
                cell.alignment = Alignment(horizontal="right")
            if j == 5:
                cell.number_format = "0.00%"
                cell.alignment = Alignment(horizontal="right")
    for col, w in [("A", 40), ("B", 20), ("C", 11), ("D", 14), ("E", 16), ("F", 10), ("G", 12), ("H", 14), ("I", 12)]:
        ws.column_dimensions[col].width = w
    note_row = countries_row + len(stats["countries"][:12]) + 3
    notes = [
        f"Легитимная почтовая инфраструктура: {cats['legit']['ips']} IP-адресов и {fmt_int(cats['legit']['connections'])} подключений ({pct(cats['legit']['conn_share'])}).",
        f"Подозрительные: {cats['suspicious']['ips']} IP-адресов, {fmt_int(cats['suspicious']['connections'])} подключений ({pct(cats['suspicious']['conn_share'])}).",
        f"Требуют проверки/не почтовые: {total_ips - cats['legit']['ips'] - cats['suspicious']['ips']} IP-адресов, включая {cats['scanner']['ips']} безвредных сканеров.",
        f"Методика и ограничения — в отчёте «Отчет_геолокация_IP.docx». Скрипт: {APP_NAME} {VERSION}.",
    ]
    for i, n in enumerate(notes):
        ws.cell(row=note_row + i, column=1, value=n).font = Font(name="Calibri", size=9, italic=True, color="595959")
        ws.merge_cells(start_row=note_row + i, start_column=1, end_row=note_row + i, end_column=6)

    def make_sheet(title: str, items: list[IpRecord], table_name: str) -> None:
        sh = wb.create_sheet(title)
        sh.sheet_view.showGridLines = False
        headers = [
            "IP-адрес", "Подключений", "Доля", "Категория", "Страна (код)", "Страна",
            "Регион", "Город", "ASN", "Организация ASN", "PTR", "FCrDNS", "Домен PTR",
            "Возраст домена, дн.", "Регистрация домена", "Причина / признак",
            "Широта", "Долгота", "Часовой пояс",
        ]
        for j, h in enumerate(headers, 1):
            sh.cell(row=1, column=j, value=h)
        for c in range(1, len(headers) + 1):
            cell = sh.cell(row=1, column=c)
            cell.fill = hdr_fill
            cell.font = hdr_font
            cell.border = border
            cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
        sh.row_dimensions[1].height = 32
        for i, x in enumerate(items, 2):
            vals = x.to_excel_row(total_conn)
            for j, v in enumerate(vals, 1):
                cell = sh.cell(row=i, column=j, value=v)
                cell.border = Border(bottom=Side(style="hair", color="D9E1F2"))
                cell.font = Font(name="Calibri", size=9.5)
                if j == 2:
                    cell.number_format = "#,##0"
                    cell.alignment = Alignment(horizontal="right", vertical="center")
                elif j == 3:
                    cell.number_format = "0.00%"
                    cell.alignment = Alignment(horizontal="right", vertical="center")
                elif j == 4:
                    cell.fill = PatternFill("solid", fgColor=CATEGORY_COLORS.get(x.category, "FFFFFF"))
                    cell.font = Font(name="Calibri", size=9.5, color=CATEGORY_FONT_COLORS.get(x.category, "000000"), bold=True)
                    cell.alignment = Alignment(vertical="center")
                elif j in (10, 11, 16):
                    cell.alignment = Alignment(horizontal="left", vertical="center", wrap_text=True)
                else:
                    cell.alignment = Alignment(vertical="center", wrap_text=False)
            lines = max(
                1,
                math.ceil(len(str(x.asn_name or "")) / 46),
                math.ceil(len(str(x.ptr or "—")) / 58),
                math.ceil(len(str(x.reason or "")) / 78),
            )
            if lines > 1:
                sh.row_dimensions[i].height = min(90, 13.5 * lines + 3)
        widths = [16, 13, 13, 32, 9, 16, 18, 18, 9, 50, 62, 9, 22, 14, 14, 80, 11, 11, 20]
        for j, w in enumerate(widths, 1):
            sh.column_dimensions[get_column_letter(j)].width = w
        sh.freeze_panes = "A2"
        if items:
            tab = Table(displayName=table_name, ref=f"A1:S{len(items) + 1}")
            tab.tableStyleInfo = TableStyleInfo(name="TableStyleMedium2", showFirstColumn=False, showLastColumn=False,
                                               showRowStripes=False, showColumnStripes=False)
            sh.add_table(tab)
        else:
            sh.cell(row=2, column=1, value="Нет записей в этой категории").font = Font(italic=True, color="7F7F7F")
        sh.page_setup.orientation = "landscape"
        sh.page_setup.fitToWidth = 1
        sh.page_setup.fitToHeight = 0
        sh.sheet_properties.pageSetUpPr.fitToPage = True
        sh.print_title_rows = "1:1"

    make_sheet("Все IP", records, "AllIPs")
    make_sheet("Легитимные", stats["legit"], "LegitIPs")
    make_sheet("Подозрительные", stats["suspicious"], "SuspiciousIPs")
    verify = sorted(
        [r for r in records if r.category in ("other", "unverified_noptr", "unverified_newdomain")],
        key=lambda r: (-r.connections, r.ip),
    )
    make_sheet("Требуют проверки", verify, "VerifyIPs")
    make_sheet("Сканеры", stats["scanners"], "ScannerIPs")

    wb._sheets = [ws] + [s for s in wb._sheets if s is not ws]
    wb.active = 0
    wb.save(out_path)


# ---------------------------------------------------------------------------
# CSV / TXT / JSON
# ---------------------------------------------------------------------------
def build_csv(out_path: pathlib.Path, records: list[IpRecord], total_conn: int) -> None:
    headers = [
        "ip", "connections", "share", "category", "category_label", "country_code", "country",
        "region", "city", "asn", "asn_name", "ptr", "fcrdns", "shared_ptr", "ptr_domain",
        "domain_age_days", "domain_registered", "web_default_page", "fail2ban_bans",
        "fail2ban_services", "dnsbl_listings", "reason", "latitude", "longitude", "timezone",
    ]
    with out_path.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.writer(f, delimiter=";")
        writer.writerow(headers)
        for r in sorted(records, key=lambda x: (-x.connections, x.ip)):
            writer.writerow([
                r.ip, r.connections, f"{(r.connections / total_conn) if total_conn else 0:.8f}",
                r.category, r.category_label(), r.country_code, r.country or COUNTRY_NAMES_RU.get(r.country_code, ""),
                r.region, r.city, r.asn, r.asn_name, r.ptr, "yes" if r.fcrdns else "no",
                "yes" if r.shared_ptr else "no", r.ptr_domain, r.domain_age_days if r.domain_age_days is not None else "",
                r.domain_registered, "yes" if r.web_default_page else "no", r.fail2ban_bans,
                ",".join(r.fail2ban_services), ",".join(r.dnsbl_listings), r.reason, r.latitude, r.longitude, r.timezone,
            ])


def build_txt_lists(out_dir: pathlib.Path, records: list[IpRecord]) -> None:
    legit = sorted([r for r in records if r.category == "legit"], key=lambda r: (-r.connections, r.ip))
    suspicious = sorted([r for r in records if r.category == "suspicious"], key=lambda r: (-r.connections, r.ip))
    not_legit = sorted([r for r in records if r.category != "legit"], key=lambda r: (-r.connections, r.ip))
    (out_dir / "legit_ips.txt").write_text("\n".join(r.ip for r in legit) + ("\n" if legit else ""), encoding="utf-8")
    (out_dir / "suspicious_ips.txt").write_text("\n".join(r.ip for r in suspicious) + ("\n" if suspicious else ""), encoding="utf-8")
    (out_dir / "not_legit_ips.txt").write_text(
        "\n".join(f"{r.ip}\t{r.category}\t{r.connections}" for r in not_legit) + ("\n" if not_legit else ""),
        encoding="utf-8",
    )


def build_summary_json(out_path: pathlib.Path, stats: dict[str, Any], config: dict[str, Any]) -> None:
    summary = {
        "meta": {
            "script": f"{APP_NAME} {VERSION}",
            "generated_at": dt.datetime.now().astimezone().isoformat(timespec="seconds"),
            "input_name": config["input_name"],
            "date": config["date"],
            "sources": {k: config.get(k) for k in ("geojs_used", "rdap_used", "fail2ban_used", "dnsbl_used", "web_used")},
            "input_meta": stats["meta"],
        },
        "total_ips": stats["total_ips"],
        "total_connections": stats["total_connections"],
        "categories": stats["categories"],
        "countries": stats["countries"],
        "asns": stats["asns"],
    }
    out_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")


# ---------------------------------------------------------------------------
# Электронная почта
# ---------------------------------------------------------------------------
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+$")

EMAIL_MIME_TYPES = {
    ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ".pdf": "application/pdf",
    ".txt": "text/plain",
    ".csv": "text/csv",
    ".json": "application/json",
    ".png": "image/png",
}


def parse_email_addresses(values: Optional[list[str]]) -> list[tuple[str, str]]:
    if not values:
        return []
    result: list[tuple[str, str]] = []
    seen: set[str] = set()
    for name, address in getaddresses(values):
        address = address.strip()
        if not address:
            continue
        if not EMAIL_RE.match(address):
            raise ValueError(f"некорректный адрес электронной почты: {address!r}")
        key = address.lower()
        if key in seen:
            continue
        seen.add(key)
        result.append((name.strip(), address))
    return result


def resolve_smtp_password(args: argparse.Namespace) -> str:
    if args.smtp_password:
        return args.smtp_password
    env_name = (args.smtp_password_env or "IP_REPORT_SMTP_PASSWORD").strip()
    env_value = os.environ.get(env_name, "")
    if env_value:
        return env_value
    if args.smtp_user:
        if sys.stdin.isatty():
            try:
                return getpass.getpass("Пароль SMTP: ")
            except (EOFError, KeyboardInterrupt) as exc:
                raise ValueError("ввод пароля SMTP отменён") from exc
        raise ValueError(
            f"не задан пароль SMTP: используйте --smtp-password или переменную окружения {env_name}"
        )
    return ""


def prepare_email_settings(args: argparse.Namespace) -> Optional[dict[str, Any]]:
    """Проверяет параметры почты до долгого сбора данных."""
    if not args.email_to:
        return None
    if not args.smtp_host:
        raise ValueError("для отправки письма нужен --smtp-host")
    recipients = parse_email_addresses(args.email_to)
    if not recipients:
        raise ValueError("не указаны корректные адресаты (--email-to)")

    from_value = args.email_from.strip()
    if not from_value and args.smtp_user and "@" in args.smtp_user:
        from_value = args.smtp_user.strip()
    sender_name, sender_address = parseaddr(from_value)
    if not sender_address or not EMAIL_RE.match(sender_address):
        raise ValueError("не указан или некорректен адрес отправителя (--email-from)")

    if args.smtp_password and not args.smtp_user:
        LOG.warning("SMTP: --smtp-password указан без --smtp-user; пароль не будет использован.")
    password = resolve_smtp_password(args)

    port = args.smtp_port
    if not port or port <= 0:
        if args.smtp_security == "ssl":
            port = 465
        elif args.smtp_security == "none":
            port = 25
        else:
            port = 587
    security = args.smtp_security
    if security == "auto":
        if port == 465:
            security = "ssl"
        elif port == 25:
            security = "starttls-if-available"
        else:
            security = "starttls"
    if security == "none" and args.smtp_user:
        LOG.warning("SMTP: используется незашифрованное соединение; учётные данные будут переданы в открытом виде.")
    if args.smtp_insecure:
        LOG.warning("SMTP: проверка TLS-сертификата отключена (--smtp-insecure).")

    return {
        "host": args.smtp_host.strip(),
        "port": port,
        "security": security,
        "timeout": args.smtp_timeout,
        "user": args.smtp_user.strip(),
        "password": password,
        "insecure": args.smtp_insecure,
        "sender": (sender_name.strip(), sender_address),
        "recipients": recipients,
        "subject": args.email_subject.strip(),
        "body": args.email_body,
        "attach": args.email_attach,
    }


def collect_email_attachments(out_dir: pathlib.Path, mode: str, pdf_path: Optional[pathlib.Path]) -> list[pathlib.Path]:
    names = ["Отчет_геолокация_IP.docx", "Геолокация_IP.xlsx"]
    if pdf_path is not None:
        names.append(pdf_path.name)
    if mode == "all":
        names.extend([
            "legit_ips.txt",
            "suspicious_ips.txt",
            "not_legit_ips.txt",
            "all_ips.csv",
            "summary.json",
            "category_chart.png",
        ])
    attachments: list[pathlib.Path] = []
    for name in names:
        path = out_dir / name
        if path.exists() and path.is_file():
            attachments.append(path)
    return attachments


def build_email_body(stats: dict[str, Any], config: dict[str, Any], attachment_names: list[str]) -> str:
    cats = {c["key"]: c for c in stats["categories"]}
    total_ips = stats["total_ips"]
    total_conn = stats["total_connections"]
    unconfirmed = total_ips - cats["legit"]["ips"] - cats["suspicious"]["ips"]
    lines = [
        "Здравствуйте!",
        "",
        "Во вложении отчёт о геолокации и классификации IP-адресов.",
        "",
        f"Источник: {config['input_name']}",
        f"Дата среза: {config['date']}",
        f"IP-адресов: {fmt_int(total_ips)}",
        f"Подключений: {fmt_int(total_conn)}",
        f"Легитимная почтовая инфраструктура: {cats['legit']['ips']} {ip_word(cats['legit']['ips'])} "
        f"({pct(cats['legit']['conn_share'])} подключений)",
        f"Подозрительные: {cats['suspicious']['ips']} {ip_word(cats['suspicious']['ips'])} "
        f"({pct(cats['suspicious']['conn_share'])} подключений)",
        f"Требуют проверки / не почтовые: {unconfirmed} {ip_word(unconfirmed)}",
    ]
    suspicious = stats.get("suspicious") or []
    if suspicious:
        top = suspicious[:3]
        lines.append(
            "Крупнейшие подозрительные: " + ", ".join(f"{r.ip} ({fmt_int(r.connections)})" for r in top)
        )
    lines.extend([
        "",
        "Вложения:",
        *[f"- {name}" for name in attachment_names],
        "",
        "Отчёт сформирован автоматически.",
    ])
    return "\n".join(lines)


def build_email_message(
    sender: tuple[str, str],
    recipients: list[tuple[str, str]],
    subject: str,
    body: str,
    attachments: list[pathlib.Path],
) -> EmailMessage:
    msg = EmailMessage()
    msg["From"] = formataddr(sender) if sender[0] else sender[1]
    msg["To"] = ", ".join(formataddr((name, addr)) if name else addr for name, addr in recipients)
    msg["Subject"] = subject
    msg["Date"] = formatdate(localtime=True)
    msg.set_content(body, charset="utf-8", cte="base64")
    for path in attachments:
        ctype = EMAIL_MIME_TYPES.get(path.suffix.lower())
        if not ctype:
            ctype = mimetypes.guess_type(path.name)[0] or "application/octet-stream"
        maintype, subtype = ctype.split("/", 1)
        msg.add_attachment(
            path.read_bytes(),
            maintype=maintype,
            subtype=subtype,
            filename=path.name,
        )
    return msg


def send_report_email(
    settings: dict[str, Any],
    out_dir: pathlib.Path,
    stats: dict[str, Any],
    config: dict[str, Any],
    pdf_path: Optional[pathlib.Path],
) -> tuple[bool, str]:
    attachments = collect_email_attachments(out_dir, settings.get("attach", "all"), pdf_path)
    if not attachments:
        return False, "нет файлов для вложения"
    attachment_names = [p.name for p in attachments]
    subject = settings.get("subject") or (
        f"Отчёт о геолокации IP-адресов — {config['input_name']} — {config['date']}"
    )
    body = settings.get("body") or build_email_body(stats, config, attachment_names)
    msg = build_email_message(
        settings["sender"],
        settings["recipients"],
        subject,
        body,
        attachments,
    )
    host = settings["host"]
    port = settings["port"]
    security = settings["security"]
    timeout = settings["timeout"]
    user = settings["user"]
    password = settings["password"]
    recipients_text = ", ".join(addr for _, addr in settings["recipients"])

    context = ssl.create_default_context()
    if settings.get("insecure"):
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

    LOG.info("SMTP: отправка письма на %s (%s:%s, %s, вложений: %s)...",
             recipients_text, host, port, security, len(attachments))
    tls_active = False
    try:
        if security == "ssl":
            smtp = smtplib.SMTP_SSL(host, port, timeout=timeout, context=context)
            tls_active = True
        else:
            smtp = smtplib.SMTP(host, port, timeout=timeout)
        with smtp:
            smtp.ehlo()
            if security == "starttls":
                smtp.starttls(context=context)
                smtp.ehlo()
                tls_active = True
            elif security == "starttls-if-available":
                if smtp.has_extn("starttls"):
                    smtp.starttls(context=context)
                    smtp.ehlo()
                    tls_active = True
                else:
                    LOG.warning("SMTP: сервер не поддерживает STARTTLS; соединение остаётся незашифрованным.")
            elif security == "none":
                tls_active = False
            if user and not tls_active:
                LOG.warning("SMTP: вход с учётными данными выполняется без шифрования.")
            if user:
                smtp.login(user, password)
            smtp.send_message(msg)
    except Exception as exc:
        return False, str(exc)
    return True, f"письмо отправлено: {recipients_text}"


# ---------------------------------------------------------------------------
# PDF (опционально)
# ---------------------------------------------------------------------------
def convert_to_pdf(docx_path: pathlib.Path, out_dir: pathlib.Path) -> Optional[pathlib.Path]:
    candidates = []
    for name in ("soffice", "libreoffice"):
        path = shutil.which(name)
        if path:
            candidates.append(path)
    if os.name == "nt":
        for p in (
            r"C:\Program Files\LibreOffice\program\soffice.exe",
            r"C:\Program Files (x86)\LibreOffice\program\soffice.exe",
        ):
            if pathlib.Path(p).exists():
                candidates.append(p)
    if not candidates:
        LOG.info("PDF не создан: LibreOffice не найден (это необязательно).")
        return None
    soffice = candidates[0]
    temp_profile = tempfile.mkdtemp(prefix="ip_report_lo_")
    try:
        cmd = [
            soffice, "--headless", "--norestore",
            f"-env:UserInstallation={pathlib.Path(temp_profile).as_uri()}",
            "--convert-to", "pdf", "--outdir", str(out_dir), str(docx_path),
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=180)
        if proc.returncode != 0:
            LOG.warning("LibreOffice вернул ошибку %s: %s", proc.returncode, (proc.stderr or proc.stdout).strip()[:300])
            return None
        pdf = out_dir / (docx_path.stem + ".pdf")
        return pdf if pdf.exists() else None
    except Exception as exc:
        LOG.warning("Не удалось создать PDF: %s", exc)
        return None
    finally:
        shutil.rmtree(temp_profile, ignore_errors=True)


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------
def parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Локальный генератор отчёта о геолокации и классификации IP-адресов",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("input", help="текстовый файл со строками «количество подключений — IP-адрес»")
    parser.add_argument("-o", "--output", default="", help="каталог для результатов (по умолчанию ip_report_<timestamp>)")
    parser.add_argument("--force", action="store_true", help="перезаписать существующие файлы в каталоге -o")
    parser.add_argument("--no-http", action="store_true", help="отключить все HTTP-источники (GeoJS, RDAP, веб-проверки)")
    parser.add_argument("--geo", choices=("auto", "dns", "geojs"), default="auto",
                        help="источник геолокации: auto (GeoJS + fallback DNS), dns, geojs")
    parser.add_argument("--no-rdap", action="store_true", help="не запрашивать RDAP (возраст доменов)")
    parser.add_argument("--no-web", action="store_true", help="не проверять веб-заглушки")
    parser.add_argument("--dnsbl", action="store_true", help="проверить адреса по DNSBL (Spamhaus/SpamCop/Barracuda/UCEPROTECT)")
    parser.add_argument("--fail2ban-csv", default="", help="CSV/журнал Fail2Ban с IP-адресами и событиями Ban")
    parser.add_argument("--threads", type=int, default=32, help="число потоков для DNS/HTTP")
    parser.add_argument("--timeout", type=float, default=6.0, help="таймаут HTTP-запросов, сек")
    parser.add_argument("--dns-timeout", type=float, default=4.0, help="таймаут DNS-запросов, сек")
    parser.add_argument("--dns", default="", help="DNS-сервер(ы) через запятую; иначе автоопределение")
    parser.add_argument("--suspicious-volume", type=int, default=0,
                        help="порог подключений для подозрительных (0 = авто: 1%% объёма, но не менее 100 и не более 500)")
    parser.add_argument("--new-domain-days", type=int, default=180,
                        help="возраст домена (дней), при котором он считается новым")
    parser.add_argument("--no-pdf", action="store_true", help="не пытаться создать PDF")
    parser.add_argument("--quiet", action="store_true", help="меньше сообщений в консоль")

    email = parser.add_argument_group("Отправка отчёта по электронной почте")
    email.add_argument("--email-to", action="append", default=None,
                       help="адресат(ы); можно несколько раз или через запятую")
    email.add_argument("--email-from", default="",
                       help="адрес отправителя (если не задан, берётся --smtp-user при наличии @)")
    email.add_argument("--smtp-host", default="", help="SMTP-сервер")
    email.add_argument("--smtp-port", type=int, default=0,
                       help="порт SMTP (0 = авто: 465 для ssl, 25 для none, иначе 587)")
    email.add_argument("--smtp-security", choices=("auto", "starttls", "ssl", "none"), default="auto",
                       help="защита соединения с SMTP")
    email.add_argument("--smtp-user", default="", help="имя пользователя SMTP")
    email.add_argument("--smtp-password", default="",
                       help="пароль SMTP (не рекомендуется: лучше использовать --smtp-password-env)")
    email.add_argument("--smtp-password-env", default="IP_REPORT_SMTP_PASSWORD",
                       help="имя переменной окружения с паролем SMTP")
    email.add_argument("--smtp-timeout", type=float, default=30.0, help="таймаут SMTP, сек")
    email.add_argument("--smtp-insecure", action="store_true",
                       help="не проверять TLS-сертификат SMTP (не рекомендуется)")
    email.add_argument("--email-subject", default="", help="тема письма (по умолчанию формируется автоматически)")
    email.add_argument("--email-body", default="", help="текст письма (по умолчанию формируется автоматически)")
    email.add_argument("--email-attach", choices=("main", "all"), default="all",
                       help="main = DOCX/XLSX/PDF; all = также CSV, JSON, TXT-списки и диаграмма")
    return parser.parse_args(argv)


def main(argv: Optional[list[str]] = None) -> int:
    args = parse_args(argv)
    logging.basicConfig(
        level=logging.WARNING if args.quiet else logging.INFO,
        format="%(message)s",
        stream=sys.stderr,
    )
    input_path = pathlib.Path(args.input).expanduser()
    if not input_path.exists():
        LOG.error("Файл не найден: %s", input_path)
        return 2
    if input_path.is_dir():
        LOG.error("Ожидается файл, а не каталог: %s", input_path)
        return 2

    email_settings = None
    try:
        email_settings = prepare_email_settings(args)
    except ValueError as exc:
        LOG.error("Ошибка параметров почты: %s", exc)
        return 2

    date_str = dt.datetime.now().strftime("%d.%m.%Y")
    if args.output:
        out_dir = pathlib.Path(args.output).expanduser()
    else:
        out_dir = pathlib.Path(f"ip_report_{dt.datetime.now().strftime('%Y%m%d_%H%M%S')}")
    if out_dir.exists() and any(out_dir.iterdir()) and not args.force:
        if args.output:
            LOG.error("Каталог %s не пуст. Используйте --force или другой -o.", out_dir)
            return 2
        out_dir = pathlib.Path(f"{out_dir}_{dt.datetime.now().strftime('%H%M%S')}")
    out_dir.mkdir(parents=True, exist_ok=True)

    LOG.info("Читаю %s...", input_path)
    records, meta = parse_input_file(input_path)
    if not records:
        LOG.error("В файле не найдено ни одного IPv4-адреса.")
        return 2
    for w in meta["warnings"][:15]:
        LOG.warning("  %s", w)
    if len(meta["warnings"]) > 15:
        LOG.warning("  ... и ещё %s предупреждений", len(meta["warnings"]) - 15)
    total_conn = meta["connections"]
    threshold = args.suspicious_volume
    if threshold <= 0:
        threshold = max(100, int(min(500, round(total_conn * 0.01))))
    LOG.info("IP: %s, подключений: %s, порог подозрительности: %s", len(records), fmt_int(total_conn), fmt_int(threshold))

    dns_servers = [x.strip() for x in args.dns.split(",") if x.strip()] if args.dns else detect_dns_servers()
    LOG.info("DNS-сервер(ы): %s", ", ".join(dns_servers))
    resolver = DnsResolver(dns_servers, timeout=args.dns_timeout)
    dns_enrich(records, resolver, args.threads)

    http_enabled = not args.no_http
    geojs_used = False
    rdap_used = False
    if http_enabled:
        if args.geo != "dns":
            geojs_used = probe_geojs(GEOJS_URL, args.timeout)
            if geojs_used:
                geojs_enrich(records, GEOJS_URL, args.timeout)
            else:
                LOG.warning("GeoJS недоступен — используются только DNS-данные (страна/ASN без города).")
        if not args.no_rdap:
            rdap_used = probe_rdap(RDAP_URL, args.timeout)
            if rdap_used:
                rdap_enrich(records, RDAP_URL, args.timeout, args.threads)
            else:
                LOG.warning("RDAP недоступен — возраст доменов не проверялся.")
    else:
        LOG.info("HTTP отключён (--no-http): используются DNS-данные и PTR/FCrDNS.")

    web_used = False
    if http_enabled and not args.no_web and (geojs_used or rdap_used):
        candidates = any(
            r.ptr_domain and r.connections >= threshold
            and (r.domain_age_days is None or r.domain_age_days < 365)
            for r in records
        )
        if candidates:
            web_check(records, args.timeout, threshold, args.threads)
            web_used = True

    fail2ban_used = False
    if args.fail2ban_csv:
        f2b = load_fail2ban_csv(pathlib.Path(args.fail2ban_csv))
        for r in records:
            if r.ip in f2b:
                r.fail2ban_bans, r.fail2ban_services = f2b[r.ip]
        fail2ban_used = bool(f2b)

    dnsbl_used = False
    if args.dnsbl:
        dnsbl_check(records, resolver, threshold, args.threads)
        dnsbl_used = any(r.dnsbl_listings for r in records)

    LOG.info("Классификация...")
    classify(records, threshold, args.new_domain_days)

    for r in records:
        if not r.country:
            r.country = COUNTRY_NAMES_RU.get(r.country_code, r.country_code)
    stats = compute_stats(records, meta)
    stats["records"] = records

    config = {
        "input_name": input_path.name,
        "date": date_str,
        "geojs_used": geojs_used,
        "rdap_used": rdap_used,
        "web_used": web_used,
        "fail2ban_used": fail2ban_used,
        "fail2ban_name": pathlib.Path(args.fail2ban_csv).name if args.fail2ban_csv else "",
        "dnsbl_used": dnsbl_used,
        "threshold": threshold,
        "new_domain_days": args.new_domain_days,
    }

    build_txt_lists(out_dir, records)
    build_csv(out_dir / "all_ips.csv", records, total_conn)
    build_summary_json(out_dir / "summary.json", stats, config)

    chart_path = make_category_chart(stats, out_dir / "category_chart.png")
    if chart_path is None:
        LOG.info("Диаграмма не создана (нет Pillow/шрифтов/данных).")

    if not DOCX_AVAILABLE or not XLSX_AVAILABLE:
        missing = []
        if not DOCX_AVAILABLE:
            missing.append("python-docx")
        if not XLSX_AVAILABLE:
            missing.append("openpyxl")
        LOG.error("Для DOCX/XLSX установите: pip install %s. CSV/TXT уже созданы в %s", " ".join(missing), out_dir)
        return 3

    docx_path = out_dir / "Отчет_геолокация_IP.docx"
    xlsx_path = out_dir / "Геолокация_IP.xlsx"
    LOG.info("Формирую DOCX...")
    build_docx(docx_path, stats, config, chart_path)
    LOG.info("Формирую XLSX...")
    build_xlsx(xlsx_path, stats, config)

    pdf_path = None
    if not args.no_pdf:
        LOG.info("Пробую создать PDF...")
        pdf_path = convert_to_pdf(docx_path, out_dir)
    if pdf_path:
        LOG.info("PDF: %s", pdf_path)

    exit_code = 0
    if email_settings:
        ok, message = send_report_email(email_settings, out_dir, stats, config, pdf_path)
        if ok:
            LOG.info("%s", message)
        else:
            LOG.error("Не удалось отправить письмо: %s", message)
            exit_code = 4

    LOG.info("Готово. Результаты в %s", out_dir.resolve())
    for key in CATEGORY_ORDER:
        c = next(x for x in stats["categories"] if x["key"] == key)
        LOG.info("  %-38s %4s IP  %8s подкл.  %6s", c["name"], c["ips"], fmt_int(c["connections"]), pct(c["conn_share"]))
    LOG.info("  Легитимные: %s", out_dir / "legit_ips.txt")
    LOG.info("  Отчёт:     %s", docx_path)
    LOG.info("  Таблица:   %s", xlsx_path)
    if pdf_path:
        LOG.info("  PDF:       %s", pdf_path)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
