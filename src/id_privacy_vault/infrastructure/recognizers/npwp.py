"""Indonesian NPWP (Nomor Pokok Wajib Pajak) recognizer.

Supports:
- Legacy 15-digit formatted NPWP (XX.XXX.XXX.X-XXX.XXX)
- Legacy 15-digit unformatted NPWP with tax context
- Unified 16-digit NIK-NPWP / corporate 0-padded 16-digit NPWP (PMK 112/2022)
"""

from __future__ import annotations

import re

from id_privacy_vault.domain.entities import EntityType, PiiEntity
from id_privacy_vault.domain.ports import EntityRecognizerPort
from id_privacy_vault.infrastructure.recognizers.nik import is_valid_nik

_NPWP_15_FORMATTED_RE = re.compile(
    r"(?<!\d)(\d{2}\.\d{3}\.\d{3}\.\d-\d{3}\.\d{3})(?!\d)"
)
_NPWP_16_FORMATTED_RE = re.compile(
    r"(?<!\d)(\d{4}\.\d{4}\.\d{4}\.\d{4})(?!\d)"
)
_NPWP_UNFORMATTED_RE = re.compile(r"(?<!\d)(\d{15,16})(?!\d)")
_NPWP_CONTEXT_RE = re.compile(
    r"\b(?:npwp\s*1[56]?|npwp|wajib\s+pajak|nomor\s+pajak|tax\s*id|djp)\b",
    re.IGNORECASE,
)
_COMPETING_LABEL_RE = re.compile(
    r"\b(?:nik|ktp|e-?ktp|kependudukan|rekening|no\.?\s*rek|norek|kartu|paspor|passport|"
    r"hp|telp|telepon|email|surel|pesanan|order|invoice|tiket|resi)\b",
    re.IGNORECASE,
)
_INTERVENING_NUMBER_RE = re.compile(r"\d{6,}|\d{2}\.\d{3}\.\d{3}")


def _valid_legacy_npwp_15(digits: str) -> bool:
    if len(digits) != 15 or not digits.isdigit():
        return False
    # First 2 digits identify taxpayer category (cannot be 00) and core ID cannot be all zeros
    return digits[:2] != "00" and digits[2:8] != "000000" and digits[9:12] != "000"


def _valid_npwp_16(digits: str) -> tuple[bool, str]:
    if len(digits) != 16 or not digits.isdigit():
        return False, ""
    valid_nik, _ = is_valid_nik(digits)
    if valid_nik:
        return True, "unified_nik_npwp16"
    # Corporate / non-individual NPWP16 prefixes '0' to the legacy 15-digit NPWP
    if digits.startswith("0") and _valid_legacy_npwp_15(digits[1:]):
        return True, "corporate_npwp16"
    return False, ""


class NpwpRecognizer(EntityRecognizerPort):
    """Detects 15-digit legacy NPWP and 16-digit unified NIK-NPWP identifiers."""

    @property
    def name(self) -> str:
        return "id_npwp"

    @property
    def entity_type(self) -> EntityType:
        return EntityType.NPWP

    def detect(self, text: str) -> list[PiiEntity]:
        results: list[PiiEntity] = []
        covered_spans: list[tuple[int, int]] = []

        # 1. Formatted 15-digit NPWP (XX.XXX.XXX.X-XXX.XXX)
        for match in _NPWP_15_FORMATTED_RE.finditer(text):
            raw = match.group(1)
            digits = re.sub(r"\D", "", raw)
            if not _valid_legacy_npwp_15(digits):
                continue
            span = (match.start(1), match.end(1))
            covered_spans.append(span)
            results.append(
                PiiEntity(
                    entity_type=EntityType.NPWP,
                    start=span[0],
                    end=span[1],
                    text=raw,
                    confidence=0.98,
                    recognizer=self.name,
                    metadata=(("format", "npwp15_formatted"),),
                )
            )

        # 2. Formatted 16-digit NPWP (XXXX.XXXX.XXXX.XXXX)
        for match in _NPWP_16_FORMATTED_RE.finditer(text):
            raw = match.group(1)
            digits = re.sub(r"\D", "", raw)
            ok, fmt = _valid_npwp_16(digits)
            if not ok:
                continue
            span = (match.start(1), match.end(1))
            covered_spans.append(span)
            results.append(
                PiiEntity(
                    entity_type=EntityType.NPWP,
                    start=span[0],
                    end=span[1],
                    text=raw,
                    confidence=0.97,
                    recognizer=self.name,
                    metadata=(("format", fmt),),
                )
            )

        # 3. Context-anchored unformatted 15-digit or 16-digit NPWP
        for match in _NPWP_UNFORMATTED_RE.finditer(text):
            span = (match.start(1), match.end(1))
            if any(not (span[1] <= s or span[0] >= e) for s, e in covered_spans):
                continue

            prefix_window = text[max(0, span[0] - 45) : span[0]]
            context_matches = list(_NPWP_CONTEXT_RE.finditer(prefix_window))
            if not context_matches:
                continue
            between = prefix_window[context_matches[-1].end() :]
            if _COMPETING_LABEL_RE.search(between) or _INTERVENING_NUMBER_RE.search(between):
                continue

            digits = match.group(1)
            if len(digits) == 15 and _valid_legacy_npwp_15(digits):
                results.append(
                    PiiEntity(
                        entity_type=EntityType.NPWP,
                        start=span[0],
                        end=span[1],
                        text=digits,
                        confidence=0.95,
                        recognizer=self.name,
                        metadata=(("format", "npwp15_unformatted"),),
                    )
                )
            elif len(digits) == 16:
                ok, fmt = _valid_npwp_16(digits)
                if ok:
                    results.append(
                        PiiEntity(
                            entity_type=EntityType.NPWP,
                            start=span[0],
                            end=span[1],
                            text=digits,
                            confidence=0.97,
                            recognizer=self.name,
                            metadata=(("format", fmt),),
                        )
                    )

        return results
