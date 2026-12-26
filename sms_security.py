"""
SMS Security — Tek dosya Python implementasyonu

Çok katmanlı SMS güvenilirlik analizi:
  1. Metin ve dil normalizasyonu (homoglyph, zero-width, leetspeak)
  2. URL ve domain istihbaratı (kısa link, punycode, typosquatting)
  3. Gönderen (Sender ID) analizi
  4. Sosyal mühendislik kural motoru
  5. Hibrit skorlama (0-100) + açıklanabilir rapor

Kullanım:
  python sms_security.py --text "SMS metni" [--sender "GÖNDEREN"] [--offline]
  python sms_security.py --json '{"sender":"ZIRAAT","text":"..."}'
  python sms_security.py --test

Kütüphane olarak:
  from sms_security import analyze_sms, SmsInput
  report = analyze_sms(SmsInput(text="..."))
"""

from __future__ import annotations

import argparse
import json
import os
import re
import socket
import sqlite3
import sys
import threading
import time
import unicodedata
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Tuple
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

# =====================================================================
# 1. SABİTLER
# =====================================================================

HOMOGLYPH_MAP: Dict[str, str] = {
    "а": "a",
    "е": "e",
    "о": "o",
    "р": "p",
    "с": "c",
    "у": "y",
    "х": "x",
    "і": "i",
    "ѕ": "s",
    "ԁ": "d",
    "ɡ": "g",
    "һ": "h",
    "ӏ": "l",
    "ո": "n",
    "ս": "u",
    "ν": "v",
    "ω": "w",
    "κ": "k",
    "μ": "m",
    "τ": "t",
    "А": "A",
    "В": "B",
    "Е": "E",
    "Ζ": "Z",
    "Н": "H",
    "Ι": "I",
    "Κ": "K",
    "Μ": "M",
    "Ν": "N",
    "О": "O",
    "Ρ": "P",
    "Т": "T",
    "Υ": "Y",
    "Χ": "X",
}

ZERO_WIDTH_RE = re.compile(r"[\u200B-\u200F\u202A-\u202E\u2060\uFEFF]")

LEET_MAP: Dict[str, str] = {
    "4": "a",
    "@": "a",
    "8": "b",
    "3": "e",
    "1": "i",
    "!": "i",
    "0": "o",
    "5": "s",
    "$": "s",
    "7": "t",
    "+": "t",
    "2": "z",
}

# URL çıkarımı: http(s)://..., www...., ve bilinen TLD'li çıplak domain/path
_URL_TLDS = (
    "com|net|org|io|xyz|top|info|tr|ly|gl|co|gov|edu|app|dev|link|click|"
    "online|site|website|space|tk|ml|ga|cf|gq|work|loan|shop|store|live|"
    "tv|me|us|uk"
)
URL_RE = re.compile(
    r"(https?://[^\s<>\"']+|www\.[^\s<>\"']+|"
    r"(?<![\w.])(?:[a-z0-9-]+\.)+(?:" + _URL_TLDS + r")(?:/[^\s<>\"']*)?)",
    re.IGNORECASE,
)

SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rebrand.ly",
    "cutt.ly",
    "shorturl.at",
    "rb.gy",
    "v.gd",
}

SUSPICIOUS_TLDS = (
    ".top",
    ".xyz",
    ".tk",
    ".ml",
    ".ga",
    ".cf",
    ".gq",
    ".work",
    ".click",
    ".link",
    ".loan",
    ".mom",
    ".dad",
    ".pics",
    ".rest",
    ".cam",
    ".surf",
)

BRANDS = [
    "yurticikargo",
    "araskargo",
    "mng",
    "ptt",
    "ziraat",
    "garanti",
    "akbank",
    "isbank",
    "yapikredi",
    "halkbank",
    "vakifbank",
    "okx",
    "binance",
    "bitvavo",
    "bitpanda",
    "paypal",
    "apple",
    "google",
    "microsoft",
    "amazon",
]

KNOWN_BRAND_SENDERS: Dict[str, List[str]] = {
    "yurticikargo": ["YURTICIKARGO", "YURTICI"],
    "araskargo": ["ARASKARGO"],
    "ptt": ["PTT", "PTTKARGO"],
    "ziraat": ["ZIRAAT", "ZIRAATBANK"],
    "garanti": ["GARANTI", "GARANTIBBVA"],
    "akbank": ["AKBANK"],
    "isbank": ["ISBANK"],
    "okx": ["OKX"],
    "binance": ["BINANCE"],
    "bitvavo": ["BITVAVO"],
}

GENERIC_BRANDS = ["kargo", "bank", "banka", "destek", "support", "info", "bildirim"]

PHISHING_PATH_RE = re.compile(
    r"(verify|confirm|update|login|account|secure|otp|payment|billing|"
    r"hesap|giris|dogrulama|dogrula|odeme|invest|kargo|takip|odul|hediye)",
    re.IGNORECASE,
)

PRIVATE_IP_RE = re.compile(
    r"^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|127\.|0\.|169\.254\.)"
)

# Smishing kalıpları (normalizer çıktısında aranır)
NORMALIZER_PATTERNS: List[Tuple[re.Pattern, str]] = [
    (
        re.compile(r"hesab[ıi]n[ıi]z?\s*(bloke|kilit|ask[ıi]ya|dondurul)", re.I),
        "tr-account-block",
    ),
    (
        re.compile(r"acil\s*(işlem|doğrulama|güncelleme|ödeme)", re.I),
        "tr-urgent-action",
    ),
    (
        re.compile(r"otp|tek\s*kullan[ıi]ml[ıi]k\s*şifre|doğrulama\s*kodu", re.I),
        "tr-otp-request",
    ),
    (
        re.compile(r"kargo\s*(ücret|teslimat|iade)|paketiniz\s*bekletiliyor", re.I),
        "tr-cargo-fee",
    ),
    (re.compile(r"ödül|kazand[ıi]n[ıi]z|çekiliş|hediye", re.I), "tr-prize"),
    (
        re.compile(r"iban|kripto|cüzdan|wallet|usdt|btc", re.I),
        "tr-financial-credential",
    ),
    (
        re.compile(r"urgent|account\s*(locked|suspended)|verify\s*immediately", re.I),
        "en-urgent-verify",
    ),
    (re.compile(r"one[\s-]*time\s*(code|password)|2fa|otp", re.I), "en-otp"),
    (re.compile(r"won\s*a|winner|congratulations|claim\s*your", re.I), "en-prize"),
]

# Sosyal mühendislik kuralları
RULES: List[Dict[str, Any]] = [
    {
        "id": "urgency",
        "label": "Aciliyet / zaman baskısı",
        "weight": 15,
        "pattern": re.compile(
            r"(acil|hemen|son\s*şans|24\s*saat|derhal|urgent|immediately|act\s*now)",
            re.I,
        ),
    },
    {
        "id": "threat",
        "label": "Tehdit / bloke / askıya alma",
        "weight": 20,
        "pattern": re.compile(
            r"(bloke|kilit|askıya|dondurul|ceza|icra|haciz|kapatılacak|"
            r"suspended|locked|terminated|penalty)",
            re.I,
        ),
    },
    {
        "id": "otp",
        "label": "OTP / 2FA talebi",
        "weight": 25,
        "pattern": re.compile(
            r"(otp|tek\s*kullanımlık\s*şifre|doğrulama\s*kodu|verification\s*code|2fa)",
            re.I,
        ),
    },
    {
        "id": "prize",
        "label": "Ödül / kampanya / çekiliş",
        "weight": 30,
        "pattern": re.compile(
            r"(ödül|kazan[ıi]|kazand[ıi]n[ıi]z|tebrik|çekiliş|hediye|won|winner|congratulations|claim)",
            re.I,
        ),
    },
    {
        "id": "cargo-fee",
        "label": "Kargo ücreti / teslimat sorunu",
        "weight": 25,
        "pattern": re.compile(
            r"(kargo\s*ücret|teslim\s*edilemedi|adres\s*eksik|paket.*beklet|"
            r"redelivery\s*fee|kargonuz.*teslim)",
            re.I,
        ),
    },
    {
        "id": "account-verify",
        "label": "Hesap doğrulama / güncelleme",
        "weight": 15,
        "pattern": re.compile(
            r"(do[ğg]rula|hesab[ıi]n[ıi]z[ıi]?\s*g[üu]ncelle|"
            r"verify\s*your\s*account|update\s*your\s*information)",
            re.I,
        ),
    },
    {
        "id": "credential",
        "label": "Kimlik bilgisi / kart bilgisi talebi",
        "weight": 20,
        "pattern": re.compile(
            r"(kart\s*numar|pin|cvv|şifre|password|login|credentials|giriş\s*yap)", re.I
        ),
    },
    {
        "id": "crypto",
        "label": "Kripto / cüzdan vaadi",
        "weight": 20,
        "pattern": re.compile(
            r"(kripto|bitcoin|usdt|wallet|cüzdan|investment\s*return|guaranteed\s*profit)",
            re.I,
        ),
    },
    {
        "id": "payment-request",
        "label": "Ödeme talebi",
        "weight": 22,
        "pattern": re.compile(
            r"(ödeyin|ödeyerek|ödeme\s*yap|payment|pay\s*now|tahsilat|ödeme)", re.I
        ),
    },
]

# Çıkarım regex'leri
IBAN_RE = re.compile(r"\bTR\d{2}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{2}\b", re.I)
CRYPTO_RE = re.compile(
    r"\b(0x[a-fA-F0-9]{40}|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[a-z0-9]{39,59})\b"
)
PHONE_RE = re.compile(r"(\+90|0)?\s?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{2}[\s.-]?\d{2}")
FORM_RE = re.compile(r"https?://[^\s]*form|typeform|google\.com/forms", re.I)

# Allowlist
ALLOWED_SENDERS = {
    "YURTICIKARGO",
    "ARASKARGO",
    "PTT",
    "ZIRAAT",
    "GARANTI",
    "AKBANK",
    "ISBANK",
    "OKX",
    "BINANCE",
    "TURKCELL",
    "VODAFONE",
    "TURKTELEKOM",
}

ALLOWED_DOMAINS = [
    "yurticikargo.com.tr",
    "araskargo.com.tr",
    "ptt.gov.tr",
    "ziraatbank.com.tr",
    "garantibbva.com.tr",
    "akbank.com",
    "isbank.com.tr",
    "okx.com",
    "binance.com",
]

BENIGN_PATTERNS = [
    re.compile(r"siparişiniz\s*yola\s*çıktı", re.I),
    re.compile(r"kargonuz\s*(dağıtıma|teslim)", re.I),
    re.compile(r"hesap\s*hareketiniz", re.I),
    re.compile(r"harcama\s*yap[ıi]lm[ıi][şs]t[ıi]r", re.I),
]

# Cache
CACHE_DB_PATH = os.environ.get(
    "SMS_SECURITY_CACHE_DB",
    os.path.join(os.path.expanduser("~"), ".sms_security_cache.db"),
)
CACHE_TTL_SECONDS = 60 * 60 * 24  # 24 saat

# Rate limit
RATE_MAX_TOKENS = 10
RATE_REFILL_MS = 6000


# =====================================================================
# 2. DATACLASS'LAR
# =====================================================================


@dataclass
class SmsInput:
    text: str
    sender: Optional[str] = None
    timestamp: Optional[str] = None


@dataclass
class TriggeredRule:
    id: str
    label: str
    weight: int
    evidence: str
    layer: str  # 'normalization' | 'url' | 'sender' | 'social' | 'heuristic'


@dataclass
class UrlAnalysis:
    url: str
    normalized_host: str
    is_shortened: bool
    redirect_chain: List[str]
    is_ip_based: bool
    is_punycode: bool
    homograph_suspected: bool
    levenshtein_distance: Optional[int]
    matched_brand: Optional[str]
    suspicious_tld: bool
    hidden_port: bool
    phishing_path: bool
    signals: List[str]


@dataclass
class SenderAnalysis:
    raw: str
    is_alphanumeric: bool
    brand_mismatch: bool
    spoofing_signals: List[str]


@dataclass
class ScoreResult:
    risk_score: int
    level: str
    triggered_rules: List[TriggeredRule]
    explanations: List[str]
    recommended_action: str
    ml_probability: Optional[float] = None


@dataclass
class AnalysisReport:
    input: SmsInput
    normalized_text: str
    urls: List[UrlAnalysis]
    sender_analysis: SenderAnalysis
    risk_score: int
    level: str
    triggered_rules: List[TriggeredRule]
    explanations: List[str]
    recommended_action: str
    cached: bool = False
    feedback_token: Optional[str] = None
    ml_probability: Optional[float] = None


# =====================================================================
# 3. YARDIMCI FONKSİYONLAR
# =====================================================================


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i] + [0] * len(b)
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
        prev = cur
    return prev[-1]


def extract_urls(text: str) -> List[str]:
    matches = URL_RE.findall(text)
    result: List[str] = []
    seen = set()
    for m in matches:
        url = m if m.lower().startswith(("http://", "https://")) else f"https://{m}"
        if url not in seen:
            seen.add(url)
            result.append(url)
    return result


# =====================================================================
# 4. HTTP İSTEMCİSİ (rate-limit + timeout + SSRF koruması)
# =====================================================================


class _RateLimiter:
    def __init__(self, max_tokens: int, refill_ms: int) -> None:
        self.max_tokens = max_tokens
        self.refill_ms = refill_ms
        self._buckets: Dict[str, List[float]] = {}
        self._lock = threading.Lock()

    def take(self, key: str) -> bool:
        with self._lock:
            now = time.time() * 1000
            bucket = self._buckets.get(key)
            if bucket is None:
                bucket = [float(self.max_tokens), now]
                self._buckets[key] = bucket
            elapsed = now - bucket[1]
            refill = int(elapsed / self.refill_ms) * self.max_tokens
            if refill > 0:
                bucket[0] = min(self.max_tokens, bucket[0] + refill)
                bucket[1] = now
            if bucket[0] <= 0:
                return False
            bucket[0] -= 1
            return True


_RATE_LIMITER = _RateLimiter(RATE_MAX_TOKENS, RATE_REFILL_MS)


def _assert_safe_url(url: str) -> None:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Unsupported protocol: {parsed.scheme}")
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError("Empty hostname")
    if PRIVATE_IP_RE.match(host):
        raise ValueError(f"SSRF blocked: private IP {host}")
    if host == "localhost" or host.endswith(".local") or host.endswith(".internal"):
        raise ValueError(f"SSRF blocked: {host}")
    # DNS rebinding kontrolü (best-effort)
    try:
        ip = socket.gethostbyname(host)
        if PRIVATE_IP_RE.match(ip):
            raise ValueError(f"SSRF blocked: {host} -> {ip}")
    except socket.gaierror:
        pass


def http_fetch(
    url: str,
    method: str = "GET",
    timeout: float = 5.0,
    max_retries: int = 2,
) -> Tuple[str, int]:
    """URL'yi getirir; (final_url, status) döner. Rate-limit + timeout + retry uygular."""
    _assert_safe_url(url)
    host = urlparse(url).hostname or ""
    if not _RATE_LIMITER.take(host):
        raise RuntimeError(f"Rate limit exceeded for {host}")

    last_err: Optional[Exception] = None
    for attempt in range(max_retries + 1):
        try:
            req = Request(
                url, method=method, headers={"User-Agent": "SMS-Security/1.0"}
            )
            with urlopen(req, timeout=timeout) as resp:
                return resp.geturl(), resp.status
        except HTTPError as e:
            last_err = e
            if e.code == 429 or e.code >= 500:
                pass  # retry
            else:
                raise
        except (URLError, socket.timeout) as e:
            last_err = e
        if attempt < max_retries:
            time.sleep(0.25 * (attempt + 1))
    if last_err:
        raise last_err
    raise RuntimeError("Fetch failed")


# =====================================================================
# 5. ÖNBELLEK (SQLite + bellek fallback)
# =====================================================================


class _Cache:
    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        self._memory: Dict[str, Tuple[float, str]] = {}
        self._conn: Optional[sqlite3.Connection] = None
        try:
            self._conn = sqlite3.connect(db_path, check_same_thread=False)
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS reports ("
                "  key TEXT PRIMARY KEY, ts REAL, report TEXT)"
            )
            self._conn.commit()
        except Exception:
            self._conn = None

    def get(self, key: str) -> Optional[Dict[str, Any]]:
        try:
            if self._conn is not None:
                cur = self._conn.execute(
                    "SELECT ts, report FROM reports WHERE key = ?", (key,)
                )
                row = cur.fetchone()
                if row and time.time() - row[0] < CACHE_TTL_SECONDS:
                    return json.loads(row[1])
            else:
                entry = self._memory.get(key)
                if entry and time.time() - entry[0] < CACHE_TTL_SECONDS:
                    return json.loads(entry[1])
        except Exception:
            pass
        return None

    def set(self, key: str, report_dict: Dict[str, Any]) -> None:
        payload = json.dumps(report_dict, ensure_ascii=False, default=str)
        try:
            if self._conn is not None:
                self._conn.execute(
                    "INSERT OR REPLACE INTO reports (key, ts, report) VALUES (?, ?, ?)",
                    (key, time.time(), payload),
                )
                self._conn.commit()
            else:
                self._memory[key] = (time.time(), payload)
        except Exception:
            self._memory[key] = (time.time(), payload)


_CACHE = _Cache(CACHE_DB_PATH)


# =====================================================================
# 6. KATMAN 1 — NORMALİZASYON
# =====================================================================


def normalize_text(text: str) -> Dict[str, Any]:
    text = unicodedata.normalize("NFKC", text)
    homoglyph = False
    zero_width = False
    leet = False

    if ZERO_WIDTH_RE.search(text):
        zero_width = True
        text = ZERO_WIDTH_RE.sub("", text)

    cleaned_chars: List[str] = []
    for ch in text:
        if ch in HOMOGLYPH_MAP:
            homoglyph = True
            cleaned_chars.append(HOMOGLYPH_MAP[ch])
        else:
            cleaned_chars.append(ch)
    text = "".join(cleaned_chars)

    parts: List[str] = []
    for word in re.split(r"(\s+)", text):
        if len(word) < 3:
            parts.append(word)
            continue
        if "/" in word or re.search(r"\.[a-z]{2,}", word, re.IGNORECASE):
            parts.append(word)
            continue
        if not re.search(r"[a-zA-Z]", word):
            parts.append(word)
            continue
        converted = "".join(LEET_MAP.get(c, c) for c in word)
        if converted != word:
            leet = True
        parts.append(converted)
    text = "".join(parts)

    hits = [label for pat, label in NORMALIZER_PATTERNS if pat.search(text)]
    return {
        "normalized": text.strip(),
        "homoglyph_detected": homoglyph,
        "zero_width_detected": zero_width,
        "leet_detected": leet,
        "smishing_pattern_hits": hits,
    }


# =====================================================================
# 7. KATMAN 2 — URL & DOMAIN ANALİZİ
# =====================================================================


def analyze_url(raw_url: str, offline: bool = False) -> UrlAnalysis:
    signals: List[str] = []
    empty = UrlAnalysis(
        url=raw_url,
        normalized_host="",
        is_shortened=False,
        redirect_chain=[],
        is_ip_based=False,
        is_punycode=False,
        homograph_suspected=False,
        levenshtein_distance=None,
        matched_brand=None,
        suspicious_tld=False,
        hidden_port=False,
        phishing_path=False,
        signals=["invalid-url"],
    )
    try:
        parsed = urlparse(raw_url)
        hostname = (parsed.hostname or "").lower()
        if not hostname:
            return empty
    except Exception:
        return empty

    is_ip_based = bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", hostname))
    if is_ip_based:
        signals.append("ip-based-url")

    is_punycode = "xn--" in hostname
    if is_punycode:
        signals.append("punycode")

    suspicious_tld = any(hostname.endswith(t) for t in SUSPICIOUS_TLDS)
    if suspicious_tld:
        signals.append("suspicious-tld")

    hidden_port = parsed.port not in (None, 80, 443)
    if hidden_port:
        signals.append("hidden-port")

    path = (parsed.path or "").lower()
    phishing_path = bool(PHISHING_PATH_RE.search(path)) and hostname.count(".") >= 1
    if phishing_path:
        signals.append("phishing-path")

    is_shortened = hostname in SHORTENERS
    redirect_chain: List[str] = []
    final_url = raw_url
    if is_shortened:
        signals.append("shortened-url")
        if not offline:
            try:
                resolved, _ = http_fetch(raw_url, method="HEAD", timeout=3.0)
                if resolved and resolved != raw_url:
                    redirect_chain.append(resolved)
                    final_url = resolved
            except Exception:
                signals.append("shortener-resolution-failed")

    root = hostname.replace("www.", "", 1).split(".")[0] if hostname else ""
    levenshtein_distance: Optional[int] = None
    matched_brand: Optional[str] = None
    if len(root) >= 4:
        for brand in BRANDS:
            if len(brand) < 5:  # kısa markalar için typosquat anlamlı değil
                continue
            d = levenshtein(root, brand)
            if 0 < d <= 2:
                levenshtein_distance = d
                matched_brand = brand
                signals.append(f"typosquatting:{brand}:dist={d}")
                break

    homograph_suspected = (
        is_punycode
        or any(ord(c) > 127 for c in hostname)
        or (levenshtein_distance is not None and levenshtein_distance > 0)
    )
    if homograph_suspected:
        signals.append("homograph-suspected")

    return UrlAnalysis(
        url=final_url,
        normalized_host=hostname,
        is_shortened=is_shortened,
        redirect_chain=redirect_chain,
        is_ip_based=is_ip_based,
        is_punycode=is_punycode,
        homograph_suspected=homograph_suspected,
        levenshtein_distance=levenshtein_distance,
        matched_brand=matched_brand,
        suspicious_tld=suspicious_tld,
        hidden_port=hidden_port,
        phishing_path=phishing_path,
        signals=signals,
    )


# =====================================================================
# 8. KATMAN 3 — GÖNDEREN ANALİZİ
# =====================================================================


def analyze_sender(raw: Optional[str]) -> SenderAnalysis:
    if not raw or not raw.strip():
        return SenderAnalysis(
            raw="",
            is_alphanumeric=False,
            brand_mismatch=False,
            spoofing_signals=["sender-missing"],
        )
    sender = raw.strip()
    is_alnum = bool(re.search(r"[a-zA-Z]", sender)) and not bool(
        re.match(r"^\+?\d+$", sender)
    )
    signals: List[str] = []

    if is_alnum:
        upper = sender.upper()
        known_match = any(
            any(known in upper for known in ids) for ids in KNOWN_BRAND_SENDERS.values()
        )
        if not known_match:
            signals.append("alphanumeric-unverified-sender")
        if any(g.upper() in upper for g in GENERIC_BRANDS):
            signals.append("generic-brand-sender")
    elif re.match(r"^\+?\d{10,}$", sender):
        signals.append("numeric-sender")

    return SenderAnalysis(
        raw=sender,
        is_alphanumeric=is_alnum,
        brand_mismatch=False,
        spoofing_signals=signals,
    )


# =====================================================================
# 9. KATMAN 4 — KURAL MOTORU
# =====================================================================


def run_rule_engine(text: str) -> Dict[str, Any]:
    rules: List[TriggeredRule] = []
    for r in RULES:
        m = r["pattern"].search(text)
        if m:
            rules.append(
                TriggeredRule(
                    id=r["id"],
                    label=r["label"],
                    weight=r["weight"],
                    evidence=m.group(0),
                    layer="social",
                )
            )
    return {
        "rules": rules,
        "extracted": {
            "ibans": IBAN_RE.findall(text),
            "crypto_addresses": CRYPTO_RE.findall(text),
            "phone_numbers": PHONE_RE.findall(text),
            "forms": FORM_RE.findall(text),
        },
    }


# =====================================================================
# 10. KATMAN 5 — SKORLAMA
# =====================================================================


def _level_from_score(score: int) -> str:
    if score >= 80:
        return "CRITICAL"
    if score >= 55:
        return "PHISHING"
    if score >= 30:
        return "SUSPICIOUS"
    return "SAFE"


def _action_for_level(level: str) -> str:
    return {
        "CRITICAL": (
            "Bu mesajı silin, içindeki linklere tıklamayın ve hiçbir bilgi "
            "paylaşmayın. Resmi kurumunuzu kendi kanallarından doğrulayın."
        ),
        "PHISHING": (
            "Mesajdaki bağlantıya tıklamayın. Göndereni engelleyin ve resmi "
            "uygulama/website üzerinden durumu doğrulayın."
        ),
        "SUSPICIOUS": (
            "Dikkatli olun. Linke tıklamadan önce göndereni ve alan adını "
            "resmi kanallardan doğrulayın."
        ),
        "SAFE": (
            "Herhangi bir işlem yapmanıza gerek yok gibi görünüyor. Yine de "
            "beklenmedik mesajlara karşı temkinli olun."
        ),
    }[level]


def score(
    triggered_rules: List[TriggeredRule],
    urls: List[UrlAnalysis],
    sender: SenderAnalysis,
    normalization_hits: List[str],
    ml_probability: Optional[float] = None,
) -> ScoreResult:
    rules: List[TriggeredRule] = list(triggered_rules)

    if "homoglyph" in normalization_hits:
        rules.append(
            TriggeredRule(
                id="homoglyph",
                label="Homoglyph karakter tespiti",
                weight=20,
                evidence="Latin dışı benzer karakterler bulundu",
                layer="normalization",
            )
        )
    if "zero-width" in normalization_hits:
        rules.append(
            TriggeredRule(
                id="zero-width",
                label="Zero-width karakter tespiti",
                weight=15,
                evidence="Gizli karakter enjeksiyonu",
                layer="normalization",
            )
        )

    for url in urls:
        if url.is_ip_based:
            rules.append(
                TriggeredRule(
                    id="ip-url",
                    label="IP tabanlı URL",
                    weight=20,
                    evidence=url.url,
                    layer="url",
                )
            )
        if url.is_punycode:
            rules.append(
                TriggeredRule(
                    id="punycode",
                    label="Punycode / IDN homograph",
                    weight=40,
                    evidence=url.normalized_host,
                    layer="url",
                )
            )
        if url.levenshtein_distance is not None and url.matched_brand:
            rules.append(
                TriggeredRule(
                    id="typosquatting",
                    label=f"Typosquatting: {url.matched_brand}",
                    weight=25,
                    evidence=f"Levenshtein mesafesi {url.levenshtein_distance} ({url.normalized_host})",
                    layer="url",
                )
            )
        if url.suspicious_tld:
            rules.append(
                TriggeredRule(
                    id="suspicious-tld",
                    label="Şüpheli TLD",
                    weight=12,
                    evidence=url.normalized_host,
                    layer="url",
                )
            )
        if url.is_shortened:
            rules.append(
                TriggeredRule(
                    id="shortened-url",
                    label="Kısa link",
                    weight=10,
                    evidence=url.url,
                    layer="url",
                )
            )
        if url.phishing_path:
            rules.append(
                TriggeredRule(
                    id="phishing-path",
                    label="Phishing path deseni",
                    weight=15,
                    evidence=url.url,
                    layer="url",
                )
            )

    for sig in sender.spoofing_signals:
        if sig == "sender-missing":
            continue
        w = 8 if sig == "generic-brand-sender" else 12
        rules.append(
            TriggeredRule(
                id=f"sender:{sig}",
                label=f"Gönderen sinyali: {sig}",
                weight=w,
                evidence=sender.raw or "(boş)",
                layer="sender",
            )
        )

    raw_score = sum(r.weight for r in rules)
    if ml_probability is not None:
        raw_score = raw_score * 0.7 + ml_probability * 100 * 0.3

    # Aynı id'li kuralları tekilleştir (en yüksek ağırlığı koru)
    by_id: Dict[str, TriggeredRule] = {}
    for r in rules:
        existing = by_id.get(r.id)
        if existing is None or r.weight > existing.weight:
            by_id[r.id] = r
    final_rules = list(by_id.values())

    risk_score = min(100, int(round(raw_score)))
    level = _level_from_score(risk_score)
    explanations = [f"{r.label}: {r.evidence}" for r in final_rules]
    action = _action_for_level(level)

    return ScoreResult(
        risk_score=risk_score,
        level=level,
        triggered_rules=final_rules,
        explanations=explanations,
        recommended_action=action,
        ml_probability=ml_probability,
    )


# =====================================================================
# 11. ALLOWLIST
# =====================================================================


def is_allowlisted(
    sender: Optional[str],
    text: str,
    urls: List[UrlAnalysis],
) -> bool:
    if not sender or sender.upper() not in ALLOWED_SENDERS:
        return False
    if urls:
        return all(
            any(
                u.normalized_host == d or u.normalized_host.endswith("." + d)
                for d in ALLOWED_DOMAINS
            )
            for u in urls
        )
    return any(p.search(text) for p in BENIGN_PATTERNS)


# =====================================================================
# 12. PIPELINE
# =====================================================================


def analyze_sms(
    sms_input: SmsInput,
    offline: bool = False,
    ml_probability: Optional[float] = None,
) -> AnalysisReport:
    cache_key = f"{sms_input.sender or 'unknown'}|{sms_input.text}"

    if not offline:
        cached = _CACHE.get(cache_key)
        if cached:
            return _dict_to_report(cached, cached=True)

    norm = normalize_text(sms_input.text)
    normalized_text = norm["normalized"]

    raw_urls = extract_urls(normalized_text)
    urls = [analyze_url(u, offline=offline) for u in raw_urls]

    sender = analyze_sender(sms_input.sender)
    rule_result = run_rule_engine(normalized_text)

    norm_hits: List[str] = []
    if norm["homoglyph_detected"]:
        norm_hits.append("homoglyph")
    if norm["zero_width_detected"]:
        norm_hits.append("zero-width")

    text_brands = [
        "yurticikargo",
        "ziraat",
        "garanti",
        "akbank",
        "okx",
        "binance",
        "paypal",
    ]
    has_brand = any(b in normalized_text.lower() for b in text_brands)
    if has_brand and sender.raw and re.match(r"^\+?\d{10,}$", sender.raw):
        sender.spoofing_signals.append("numeric-sender-for-brand-impersonation")

    if is_allowlisted(sender.raw, normalized_text, urls):
        report = AnalysisReport(
            input=sms_input,
            normalized_text=normalized_text,
            urls=urls,
            sender_analysis=sender,
            risk_score=0,
            level="SAFE",
            triggered_rules=[],
            explanations=["Gönderen ve içerik allowlist ile eşleşti"],
            recommended_action="Bu mesaj güvenilir görünüyor.",
            cached=False,
            feedback_token=f"fb-{int(time.time() * 1000)}",
        )
        if not offline:
            _CACHE.set(cache_key, asdict(report))
        return report

    scored = score(
        triggered_rules=rule_result["rules"],
        urls=urls,
        sender=sender,
        normalization_hits=norm_hits,
        ml_probability=ml_probability,
    )

    report = AnalysisReport(
        input=sms_input,
        normalized_text=normalized_text,
        urls=urls,
        sender_analysis=sender,
        risk_score=scored.risk_score,
        level=scored.level,
        triggered_rules=scored.triggered_rules,
        explanations=scored.explanations,
        recommended_action=scored.recommended_action,
        cached=False,
        feedback_token=f"fb-{int(time.time() * 1000)}",
        ml_probability=scored.ml_probability,
    )
    if not offline:
        _CACHE.set(cache_key, asdict(report))
    return report


def _dict_to_report(d: Dict[str, Any], cached: bool = False) -> AnalysisReport:
    inp = SmsInput(**d["input"])
    urls = [UrlAnalysis(**u) for u in d.get("urls", [])]
    sender = SenderAnalysis(**d["sender_analysis"])
    rules = [TriggeredRule(**r) for r in d.get("triggered_rules", [])]
    return AnalysisReport(
        input=inp,
        normalized_text=d["normalized_text"],
        urls=urls,
        sender_analysis=sender,
        risk_score=d["risk_score"],
        level=d["level"],
        triggered_rules=rules,
        explanations=d["explanations"],
        recommended_action=d["recommended_action"],
        cached=cached,
        feedback_token=d.get("feedback_token"),
        ml_probability=d.get("ml_probability"),
    )


# =====================================================================
# 13. TEST SENARYOLARI
# =====================================================================

SCENARIOS: List[Dict[str, Any]] = [
    {
        "name": "01 — Güvenli banka bildirimi",
        "input": {
            "sender": "ZIRAAT",
            "text": "Sayın müşterimiz, hesabınızdan 500 TL harcama yapılmıştır. Bilginize.",
        },
        "expected_level": "SAFE",
        "must_contain": [],
    },
    {
        "name": "02 — Güvenli kargo bildirimi (allowlist)",
        "input": {
            "sender": "YURTICIKARGO",
            "text": "Kargonuz dağıtıma çıkmıştır. Teslimat için evde bulunmanız gerekmektedir.",
        },
        "expected_level": "SAFE",
        "must_contain": [],
    },
    {
        "name": "03 — Kargo ücreti dolandırıcılığı",
        "input": {
            "sender": "+905321234567",
            "text": (
                "Kargonuz adres bilgisi eksikliğinden teslim edilemedi. 4.90 TL "
                "ödeyerek yeniden teslimat talep edin: http://bit.ly/kargo-odeme"
            ),
        },
        "expected_level": "CRITICAL",
        "must_contain": ["cargo-fee", "payment-request", "shortened-url"],
    },
    {
        "name": "04 — Sahte banka OTP",
        "input": {
            "sender": "+905551112233",
            "text": (
                "Güvenliğiniz için: Hesabınız askıya alınmak üzeredir. "
                "Doğrulama kodunuzu girin: https://ziraat-giris.xyz/verify"
            ),
        },
        "expected_level": "CRITICAL",
        "must_contain": ["otp", "threat"],
    },
    {
        "name": "05 — Punycode homograph link",
        "input": {
            "text": (
                "Fırsat kaçırmayın! Kargonuz teslim edilemedi: "
                "https://xn--yurtc-kargo-x9a.com/ode"
            ),
        },
        "expected_level": "PHISHING",
        "must_contain": ["punycode", "cargo-fee"],
    },
    {
        "name": "06 — Kripto yatırım scam",
        "input": {
            "text": (
                "Bitcoin kazanın! 0.5 BTC yatırın, 2 BTC geri alın. "
                "Hemen: https://bit-okx.xyz/invest"
            ),
        },
        "expected_level": "CRITICAL",
        "must_contain": ["crypto", "prize", "urgency"],
    },
    {
        "name": "07 — Hesap askıya alma tehdidi",
        "input": {
            "text": (
                "Hesabınız güvenlik nedeniyle askıya alındı. 24 saat içinde "
                "doğrulayın: https://guvenlik-giris.com/dogrula"
            ),
        },
        "expected_level": "PHISHING",
        "must_contain": ["threat", "urgency", "account-verify"],
    },
    {
        "name": "08 — Ödül / çekiliş",
        "input": {
            "text": (
                "Tebrikler! 5000 TL kazandınız. Ödülünüzü almak için: "
                "http://tinyurl.com/odul-al"
            ),
        },
        "expected_level": "PHISHING",
        "must_contain": ["prize", "shortened-url"],
    },
    {
        "name": "09 — Leetspeak + kısa link",
        "input": {
            "text": "H3s4b1n1z bl0k3 3d1ld1. H3m3n d0grul4y1n: bit.ly/d0grul4",
        },
        "expected_level": "PHISHING",
        "must_contain": ["threat", "urgency", "account-verify", "shortened-url"],
    },
    {
        "name": "10 — Cyrillic homoglyph",
        "input": {
            "text": (
                "Pаypal hesаbınız doğrulаnmаdı. Giriş yаpın: "
                "https://pаypal-giris.com/verify"
            ),
        },
        "expected_level": "PHISHING",
        "must_contain": ["homoglyph", "credential"],
    },
]


def run_tests() -> int:
    print("=" * 72)
    print("SMS Security — 10 Senaryo Testi")
    print("=" * 72)
    passed = 0
    failed = 0
    for sc in SCENARIOS:
        report = analyze_sms(SmsInput(**sc["input"]), offline=True)
        rule_ids = {r.id for r in report.triggered_rules}
        ok = report.level == sc["expected_level"]
        missing = [m for m in sc["must_contain"] if m not in rule_ids]
        if missing:
            ok = False
        status = "PASS" if ok else "FAIL"
        print(f"[{status}] {sc['name']}")
        print(
            f"        skor={report.risk_score} seviye={report.level} (beklenen={sc['expected_level']})"
        )
        if missing:
            print(f"        EKSİK KURALLAR: {missing}")
        if ok:
            passed += 1
        else:
            failed += 1
            print(f"        tetiklenenler: {sorted(rule_ids)}")
    print("=" * 72)
    print(f"Toplam: {passed}/{passed + failed} geçti")
    return failed


# =====================================================================
# 14. CLI
# =====================================================================


def parse_args(argv: List[str]) -> Tuple[Dict[str, Any], bool, bool]:
    data: Dict[str, Any] = {"text": "", "sender": None, "timestamp": None}
    offline = False
    run_test = False
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--text" and i + 1 < len(argv):
            data["text"] = argv[i + 1]
            i += 2
        elif a == "--sender" and i + 1 < len(argv):
            data["sender"] = argv[i + 1]
            i += 2
        elif a == "--timestamp" and i + 1 < len(argv):
            data["timestamp"] = argv[i + 1]
            i += 2
        elif a == "--json" and i + 1 < len(argv):
            parsed = json.loads(argv[i + 1])
            data.update(parsed)
            i += 2
        elif a == "--offline":
            offline = True
            i += 1
        elif a == "--test":
            run_test = True
            i += 1
        else:
            i += 1
    return data, offline, run_test


def main(argv: List[str]) -> int:
    data, offline, run_test = parse_args(argv)

    if run_test:
        return 0 if run_tests() == 0 else 1

    if not data.get("text"):
        print(
            "Kullanım:\n"
            '  sms_security.py --text "SMS metni" [--sender "GÖNDEREN"] [--offline]\n'
            '  sms_security.py --json \'{"sender":"...","text":"..."}\'\n'
            "  sms_security.py --test\n",
            file=sys.stderr,
        )
        return 1

    sms = SmsInput(
        text=data["text"],
        sender=data.get("sender"),
        timestamp=data.get("timestamp"),
    )
    report = analyze_sms(sms, offline=offline)
    print(json.dumps(asdict(report), indent=2, ensure_ascii=False, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
