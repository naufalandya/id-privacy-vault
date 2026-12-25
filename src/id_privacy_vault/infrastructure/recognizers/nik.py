"""High-precision Indonesian NIK (Nomor Induk Kependudukan) recognizer.

Validates:
- Exact 16-digit structure
- Authentic Kemendagri 2-digit province codes (38 provinces: 11-96)
- Non-zero kabupaten/kota and kecamatan codes
- Valid calendar date of birth (DDMMYY), including the female +40 day offset rule
- Non-zero 4-digit registration sequence
"""

from __future__ import annotations

import re

from id_privacy_vault.domain.entities import EntityType, PiiEntity
from id_privacy_vault.domain.ports import EntityRecognizerPort

KEMENDAGRI_PROVINCE_CODES: frozenset[str] = frozenset(
    {
        # Sumatra
        "11", "12", "13", "14", "15", "16", "17", "18", "19", "21",
        # Jawa
        "31", "32", "33", "34", "35", "36",
        # Bali & Nusa Tenggara
        "51", "52", "53",
        # Kalimantan
        "61", "62", "63", "64", "65",
        # Sulawesi
        "71", "72", "73", "74", "75", "76",
        # Maluku
        "81", "82",
        # Papua (including Pemekaran Papua 93-96)
        "91", "92", "93", "94", "95", "96",
    }
)

_DAYS_IN_MONTH: dict[int, int] = {
    1: 31,
    2: 29,
    3: 31,
    4: 30,
    5: 31,
    6: 30,
    7: 31,
    8: 31,
    9: 30,
    10: 31,
    11: 30,
    12: 31,
}

_NIK_CANDIDATE_RE = re.compile(r"(?<!\d)(\d{16})(?!\d)")
_NIK_CONTEXT_RE = re.compile(
    r"\b(?:nik|ktp|e-?ktp|kependudukan|dukcapil|identitas)\b",
    re.IGNORECASE,
)


def is_valid_nik(digits: str) -> tuple[bool, dict[str, str]]:
    """Validate a 16-digit Indonesian NIK against Kemendagri structural rules."""
    if len(digits) != 16 or not digits.isdigit():
        return False, {}

    province = digits[0:2]
    if province not in KEMENDAGRI_PROVINCE_CODES:
        return False, {}

    regency = digits[2:4]
    district = digits[4:6]
    if regency == "00" or district == "00":
        return False, {}

    raw_day = int(digits[6:8])
    month = int(digits[8:10])
    year_two_digit = int(digits[10:12])
    sequence = digits[12:16]

    if sequence == "0000":
        return False, {}

    if 41 <= raw_day <= 71:
        gender = "F"
        day = raw_day - 40
    elif 1 <= raw_day <= 31:
        gender = "M"
        day = raw_day
    else:
        return False, {}

    if not (1 <= month <= 12):
        return False, {}

    max_day = _DAYS_IN_MONTH[month]
    if month == 2 and year_two_digit % 4 != 0:
        max_day = 28

    if not (1 <= day <= max_day):
        return False, {}

    return True, {
        "province_code": province,
        "gender": gender,
        "dob_ddmm": f"{day:02d}{month:02d}",
    }


class NikRecognizer(EntityRecognizerPort):
    """Detects valid 16-digit Indonesian NIK numbers while rejecting random 16-digit IDs."""

    @property
    def name(self) -> str:
        return "id_nik_kemendagri"

    @property
    def entity_type(self) -> EntityType:
        return EntityType.NIK

    def detect(self, text: str) -> list[PiiEntity]:
        results: list[PiiEntity] = []
        for match in _NIK_CANDIDATE_RE.finditer(text):
            digits = match.group(1)
            valid, meta = is_valid_nik(digits)
            if not valid:
                continue

            prefix_window = text[max(0, match.start() - 45) : match.start()]
            has_context = bool(_NIK_CONTEXT_RE.search(prefix_window))
            confidence = 0.96 if has_context else 0.92

            results.append(
                PiiEntity(
                    entity_type=EntityType.NIK,
                    start=match.start(1),
                    end=match.end(1),
                    text=digits,
                    confidence=confidence,
                    recognizer=self.name,
                    metadata=tuple(sorted(meta.items())),
                )
            )
        return results
