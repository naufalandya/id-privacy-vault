"""Contact and travel identity recognizers: Email and Passport."""

from __future__ import annotations

import re

from id_privacy_vault.domain.entities import EntityType, PiiEntity
from id_privacy_vault.domain.ports import EntityRecognizerPort

_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24})(?![A-Za-z0-9_%+-]|\.[A-Za-z0-9])"
)

_PASSPORT_CONTEXT_RE = re.compile(
    r"\b(?:paspor|passport|no\.?\s*paspor|nomor\s+paspor|imigrasi)\b"
    r"(?:\s+(?:RI|Indonesia))?"
    r"[\s:=#\-]{1,4}"
    r"(?P<num>[A-Z]\d{7}|[A-Z]{2}\d{6,7})(?![A-Za-z0-9])",
    re.IGNORECASE,
)


class EmailRecognizer(EntityRecognizerPort):
    """Detects standard email addresses."""

    @property
    def name(self) -> str:
        return "email_rfc"

    @property
    def entity_type(self) -> EntityType:
        return EntityType.EMAIL

    def detect(self, text: str) -> list[PiiEntity]:
        results: list[PiiEntity] = []
        for match in _EMAIL_RE.finditer(text):
            value = match.group(1)
            results.append(
                PiiEntity(
                    entity_type=EntityType.EMAIL,
                    start=match.start(1),
                    end=match.end(1),
                    text=value,
                    confidence=0.96,
                    recognizer=self.name,
                )
            )
        return results


class PassportRecognizer(EntityRecognizerPort):
    """Context-anchored recognizer for Indonesian and international passport numbers."""

    @property
    def name(self) -> str:
        return "id_passport_context"

    @property
    def entity_type(self) -> EntityType:
        return EntityType.PASSPORT

    def detect(self, text: str) -> list[PiiEntity]:
        results: list[PiiEntity] = []
        for match in _PASSPORT_CONTEXT_RE.finditer(text):
            num = match.group("num")
            # Enforce uppercase prefix letter(s) as in real passports
            if not all(ch.isupper() for ch in num if ch.isalpha()):
                continue
            results.append(
                PiiEntity(
                    entity_type=EntityType.PASSPORT,
                    start=match.start("num"),
                    end=match.end("num"),
                    text=num,
                    confidence=0.95,
                    recognizer=self.name,
                )
            )
        return results
