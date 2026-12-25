"""Structured Indonesian street address recognizer.

Detects residential and office addresses anchored by Indonesian street prefixes
(Jl./Jalan/Gg./Komp./Perum./Kav.) corroborated by No./Blok, RT/RW, Kel./Kec.,
Indonesian cities/kabupaten, or valid 5-digit Indonesian postal codes (10000-99999).
"""

from __future__ import annotations

import re

from id_privacy_vault.domain.entities import EntityType, PiiEntity
from id_privacy_vault.domain.ports import EntityRecognizerPort

# Stop capturing before unrelated PII labels or hard delimiters.
# Check the literal "." before abbreviation lookbehinds so non-dot positions skip lookbehinds in O(1).
_ADDRESS_RE = re.compile(
    r"\b(?:Jl\.?|Jln\.?|Jalan|Gg\.?|Gang|Komp\.?|Kompleks?|Perum\.?|Perumahan|Kav\.?|Kavling)"
    r"\s+[A-Z0-9][^\n;]{4,180}?"
    r"(?="
    r"(?:,\s*|\s+)(?:(?:dan|atau|dengan|untuk)\s+)?(?:NIK|NPWP|HP|No\.?\s*HP|Telp|Telepon|Kontak|Email|Surel|Paspor|Rekening|Kartu)\b"
    r"|\.(?=\s+[A-Z])(?<!\bKel\.)(?<!\bKec\.)(?<!\bKab\.)(?<!\bNo\.)(?<!\bJl\.)(?<!\bJln\.)"
    r"(?<!\bGg\.)(?<!\bDs\.)(?<!\bKav\.)(?<!\bKomp\.)(?<!\bPerum\.)(?<!\bRT\.)(?<!\bRW\.)"
    r"(?<!\bDr\.)(?<!\bIr\.)(?<!\bProf\.)(?<!\bJend\.)(?<!\bLetjen\.)(?<!\bMayjen\.)"
    r"(?<!\bBrigjen\.)(?<!\bKol\.)(?<!\bKapt\.)(?<!\bKH\.)(?<!\bHR\.)(?<!\bMT\.)"
    r"(?<!\bTB\.)(?<!\bWR\.)(?<!\bRA\.)(?<!\bMH\.)(?<!\bH\.)(?<!\bS\.)(?<!\b[A-Z]\.[A-Z]\.)"
    r"|[;\n]|$"
    r")",
    re.IGNORECASE,
)

_FIGURATIVE_PROSE_RE = re.compile(
    r"^(?:jalan\s+(?:keluar|tengah|pintas|cerita|hidup|damai|menuju|panjang|terbaik|alternatif|"
    r"masuk|tol|raya\s+ekonomi|lain|baru|sendiri)|"
    r"kompleks\s+(?:permasalahan|masalah|isu|sistem|tantangan|regulasi)|"
    r"perumahan\s+(?:karyawan|pegawai|massal|subsidi\s+pemerintah))\b",
    re.IGNORECASE,
)
_ABBREV_PREFIX_RE = re.compile(r"^(?:Jl\.?|Jln\.?|Gg\.?|Komp\.?|Perum\.?|Kav\.?)\s+", re.IGNORECASE)

_NO_OR_BLOK_RE = re.compile(
    r"\b(?:No\.?\s*\d+[A-Za-z0-9/\-]*|Blok\s+[A-Za-z0-9/\-]+)\b",
    re.IGNORECASE,
)
_RT_RW_RE = re.compile(
    r"\bRT\.?\s*\d{1,3}\s*[/\-\s]?\s*RW\.?\s*\d{1,3}\b",
    re.IGNORECASE,
)
_KEL_KEC_RE = re.compile(
    r"\b(?:Kel\.?|Kelurahan|Kec\.?|Kecamatan|Desa|Ds\.?)\s+[A-Za-z]",
    re.IGNORECASE,
)
_CITY_KAB_RE = re.compile(
    r"\b(?:Kota|Kab\.?|Kabupaten|"
    r"Jakarta(?:\s+(?:Pusat|Selatan|Barat|Timur|Utara))?|"
    r"Bandung|Surabaya|Medan|Semarang|Yogyakarta|Makassar|Denpasar|"
    r"Tangerang(?:\s+Selatan)?|Bekasi|Depok|Bogor|Palembang|Balikpapan|"
    r"Malang|Batam|Pekanbaru|Padang|Banjarmasin|Pontianak|Manado|Solo|Surakarta|"
    r"Bandar\s+Lampung|Mataram|Kupang|Jayapura|Ambon|Samarinda|Palangkaraya|"
    r"Cirebon|Tasikmalaya|Sleman|Bantul|Sidoarjo|Gresik|Badung|Gianyar|"
    r"Jambi|Bengkulu|Banda\s+Aceh|Serang|Cilegon|Karawang|Cikarang)\b",
    re.IGNORECASE,
)
_POSTAL_RE = re.compile(r"\b([1-9]\d{4})\b")


class IndonesianAddressRecognizer(EntityRecognizerPort):
    """Detects structured Indonesian postal and street addresses with high precision."""

    @property
    def name(self) -> str:
        return "id_structured_address"

    @property
    def entity_type(self) -> EntityType:
        return EntityType.ID_ADDRESS

    def detect(self, text: str) -> list[PiiEntity]:
        results: list[PiiEntity] = []
        for match in _ADDRESS_RE.finditer(text):
            candidate = match.group(0).rstrip(" ,.;:")
            if not candidate:
                continue

            if _FIGURATIVE_PROSE_RE.search(candidate):
                continue

            # For full-word prefixes (Jalan, Gang, Kompleks, Perumahan, Kavling),
            # require the immediately following token to start with an uppercase letter or digit
            # to reject lowercase prose like "jalan tengah agar blok A2 tidak terhambat".
            is_abbrev = bool(_ABBREV_PREFIX_RE.match(candidate))
            if not is_abbrev:
                parts = candidate.split(None, 1)
                if len(parts) < 2 or not (parts[1][0].isupper() or parts[1][0].isdigit()):
                    continue

            markers: list[str] = []
            if _NO_OR_BLOK_RE.search(candidate):
                markers.append("no_or_blok")
            if _RT_RW_RE.search(candidate):
                markers.append("rt_rw")
            if _KEL_KEC_RE.search(candidate):
                markers.append("kel_kec")
            if _CITY_KAB_RE.search(candidate):
                markers.append("city_or_kab")
            postal_match = _POSTAL_RE.search(candidate)
            if postal_match:
                markers.append("postal_code")

            # Require corroborating Indonesian address structure to prevent prose false positives
            if not markers:
                continue

            # If only a city name matched with no house number / RT-RW / Kel-Kec / postal,
            # require at least 2 markers or an abbreviated street prefix
            if markers == ["city_or_kab"] and not is_abbrev:
                continue

            confidence = min(0.97, 0.84 + 0.03 * len(markers))
            end = match.start() + len(candidate)
            results.append(
                PiiEntity(
                    entity_type=EntityType.ID_ADDRESS,
                    start=match.start(),
                    end=end,
                    text=candidate,
                    confidence=round(confidence, 2),
                    recognizer=self.name,
                    metadata=(("markers", ",".join(markers)),),
                )
            )
        return results
