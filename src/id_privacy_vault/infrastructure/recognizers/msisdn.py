"""High-precision Indonesian mobile MSISDN / phone number recognizer.

Validates +62, 62, and 08 prefixes against authentic Indonesian cellular operator
numbering prefixes (0811-0899) and subscriber digit lengths (10-13 local digits).
"""

from __future__ import annotations

import re

from id_privacy_vault.domain.entities import EntityType, PiiEntity
from id_privacy_vault.domain.ports import EntityRecognizerPort

# Authentic Indonesian mobile prefixes per national numbering plan
VALID_ID_MOBILE_PREFIXES: frozenset[str] = frozenset(
    {
        # 081x
        "0811", "0812", "0813", "0814", "0815", "0816", "0817", "0818", "0819",
        # 082x
        "0821", "0822", "0823",
        # 083x
        "0831", "0832", "0833", "0838",
        # 085x
        "0851", "0852", "0853", "0855", "0856", "0857", "0858", "0859",
        # 087x
        "0877", "0878",
        # 088x
        "0881", "0882", "0883", "0884", "0885", "0886", "0887", "0888", "0889",
        # 089x
        "0895", "0896", "0897", "0898", "0899",
    }
)

_MSISDN_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9+])(?:\+62|62|0)[\s\-]?8\d{2}(?:[\s\-]?\d{2,5}){1,3}(?![A-Za-z0-9])"
)
_NON_DIGIT_RE = re.compile(r"\D")


def _normalize_id_msisdn(raw: str) -> str:
    digits = _NON_DIGIT_RE.sub("", raw)
    if digits.startswith("62"):
        return "0" + digits[2:]
    return digits


class IndonesianMsisdnRecognizer(EntityRecognizerPort):
    """Detects Indonesian mobile phone numbers (+62, 62, 08) with valid operator prefixes."""

    @property
    def name(self) -> str:
        return "id_msisdn_carrier_prefix"

    @property
    def entity_type(self) -> EntityType:
        return EntityType.MSISDN

    def detect(self, text: str) -> list[PiiEntity]:
        results: list[PiiEntity] = []
        for match in _MSISDN_CANDIDATE_RE.finditer(text):
            raw = match.group(0).rstrip(" -")
            end = match.start() + len(raw)
            local = _normalize_id_msisdn(raw)

            if not (10 <= len(local) <= 13):
                continue

            prefix = local[:4]
            if prefix not in VALID_ID_MOBILE_PREFIXES:
                continue

            # Reject degenerate repeated digit sequences (e.g. 081200000000)
            subscriber = local[4:]
            if len(set(subscriber)) == 1:
                continue

            confidence = 0.96 if raw.startswith("+62") else 0.93
            results.append(
                PiiEntity(
                    entity_type=EntityType.MSISDN,
                    start=match.start(),
                    end=end,
                    text=raw,
                    confidence=confidence,
                    recognizer=self.name,
                    metadata=(("prefix", prefix), ("e164_prefix", "+62")),
                )
            )
        return results
