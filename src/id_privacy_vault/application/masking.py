"""Deterministic non-reversible masking helpers for each supported EntityType."""

from __future__ import annotations

import re

from id_privacy_vault.domain.entities import EntityType

_DIGIT_RE = re.compile(r"\d")


def mask_entity_value(entity_type: EntityType, value: str) -> str:
    """Apply format-preserving partial masking that prevents direct PII recovery."""
    if entity_type == EntityType.PAYMENT_CARD:
        digits = _DIGIT_RE.findall(value)
        last4 = "".join(digits[-4:]) if len(digits) >= 4 else "****"
        return f"****-****-****-{last4}"

    if entity_type == EntityType.MSISDN:
        stripped = value.strip()
        prefix = stripped[:4] if stripped.startswith("+62") else stripped[:4]
        digits = "".join(_DIGIT_RE.findall(stripped))
        tail = digits[-3:] if len(digits) >= 3 else "***"
        return f"{prefix}****{tail}"

    if entity_type == EntityType.EMAIL:
        if "@" not in value:
            return "***@***"
        local, domain = value.split("@", 1)
        head = local[:2] if len(local) >= 2 else local[:1]
        return f"{head}***@{domain}"

    if entity_type == EntityType.NIK:
        digits = "".join(_DIGIT_RE.findall(value))
        if len(digits) >= 6:
            return f"{digits[:4]}{'*' * (len(digits) - 6)}{digits[-2:]}"
        return "*" * len(value)

    if entity_type == EntityType.NPWP:
        digits = "".join(_DIGIT_RE.findall(value))
        if len(digits) == 15:
            return f"{digits[:2]}.***.***.*-***.{digits[-3:]}"
        if len(digits) == 16:
            return f"{digits[:4]}**********{digits[-2:]}"
        return "**.***.***.*-***.***"

    if entity_type == EntityType.BANK_ACCOUNT:
        digits = "".join(_DIGIT_RE.findall(value))
        if len(digits) >= 4:
            return f"{'*' * (len(digits) - 4)}{digits[-4:]}"
        return "****"

    if entity_type == EntityType.PASSPORT:
        clean = value.strip()
        if len(clean) >= 4:
            return f"{clean[0]}{'*' * (len(clean) - 3)}{clean[-2:]}"
        return "********"

    if entity_type == EntityType.ID_ADDRESS:
        postal_match = re.search(r"\b([1-9]\d{4})\b", value)
        if postal_match:
            return f"[MASKED_ADDRESS {postal_match.group(1)}]"
        return "[MASKED_ADDRESS]"

    return "[MASKED]"
