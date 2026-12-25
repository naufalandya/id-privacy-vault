"""Financial PII recognizers: Luhn-validated payment cards and Indonesian bank accounts."""

from __future__ import annotations

import re

from id_privacy_vault.domain.entities import EntityType, PiiEntity
from id_privacy_vault.domain.ports import EntityRecognizerPort
from id_privacy_vault.infrastructure.recognizers.nik import is_valid_nik

_CARD_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9])(?:\d[ -]?){13,19}(?![A-Za-z0-9])")
_CARD_CONTEXT_RE = re.compile(
    r"\b(?:kartu(?:\s+(?:kredit|debit))?|credit\s*card|debit\s*card|visa|mastercard|amex|jcb|gpn|pan|cc)\b",
    re.IGNORECASE,
)

# Indonesian bank account context + account number pattern
_BANK_ACCOUNT_RE = re.compile(
    r"\b(?P<bank>BCA|BRI|Bank\s+Mandiri|Mandiri|BNI|BSI|Bank\s+Syariah\s+Indonesia|"
    r"CIMB(?:\s+Niaga)?|Permata|Danamon|BTN|OCBC(?:\s+NISP)?|Maybank|Jenius|BTPN|"
    r"rekening|no\.?\s*rek(?:ening)?|norek|account\s*(?:no|number)?)"
    r"(?:\s*(?:a\.?n\.?|[/:=#\-]|\bno\.?\b|\brek(?:ening)?\b|\bnomor\b|\bnumber\b)){0,3}"
    r"[\s:=#\-]{1,4}"
    r"(?P<acct>\d{10,16}|\d{3,4}(?:[\s\-]\d{3,4}){2,3}|\d{2,4}(?:-\d{1,7}){2,4})(?!\d)",
    re.IGNORECASE,
)

_BANK_DIGIT_LENGTHS: dict[str, tuple[int, int]] = {
    "bca": (10, 10),
    "bni": (10, 10),
    "bsi": (10, 10),
    "bank syariah indonesia": (10, 10),
    "mandiri": (13, 13),
    "bank mandiri": (13, 13),
    "bri": (15, 15),
    "cimb": (12, 14),
    "cimb niaga": (12, 14),
}


def luhn_valid(digits: str) -> bool:
    """Return True if the digit string satisfies the ISO/IEC 7812 Luhn checksum."""
    if not digits.isdigit() or len(digits) < 13:
        return False
    total = 0
    parity = len(digits) % 2
    for idx, ch in enumerate(digits):
        d = int(ch)
        if idx % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _valid_iin_prefix(digits: str) -> str | None:
    length = len(digits)
    if digits.startswith("4") and length in (13, 16, 19):
        return "visa"
    if length == 16:
        p2 = int(digits[:2])
        p4 = int(digits[:4])
        if 51 <= p2 <= 55 or 2221 <= p4 <= 2720:
            return "mastercard"
        if 3528 <= p4 <= 3589:
            return "jcb"
    if length == 15 and digits[:2] in ("34", "37"):
        return "amex"
    if length in (16, 19) and (
        digits.startswith("6011")
        or digits.startswith("65")
        or 644 <= int(digits[:3]) <= 649
    ):
        return "discover"
    if 16 <= length <= 19 and digits.startswith("62"):
        return "gpn_unionpay"
    return None


class PaymentCardRecognizer(EntityRecognizerPort):
    """Detects Luhn-validated payment card numbers (Visa, Mastercard, Amex, JCB, GPN)."""

    @property
    def name(self) -> str:
        return "payment_card_luhn"

    @property
    def entity_type(self) -> EntityType:
        return EntityType.PAYMENT_CARD

    def detect(self, text: str) -> list[PiiEntity]:
        results: list[PiiEntity] = []
        for match in _CARD_CANDIDATE_RE.finditer(text):
            raw = match.group(0).rstrip(" -")
            digits = re.sub(r"\D", "", raw)
            if not (13 <= len(digits) <= 19):
                continue

            network = _valid_iin_prefix(digits)
            if network is None:
                continue

            if not luhn_valid(digits):
                continue

            prefix_window = text[max(0, match.start() - 45) : match.start()]
            has_context = bool(_CARD_CONTEXT_RE.search(prefix_window))
            has_separators = ("-" in raw) or (" " in raw)

            # Avoid misclassifying a contiguous unformatted Indonesian NIK as a payment card
            if len(digits) == 16 and not has_separators and not has_context:
                nik_ok, _ = is_valid_nik(digits)
                if nik_ok:
                    continue

            confidence = 0.98 if (has_context or has_separators) else 0.94
            results.append(
                PiiEntity(
                    entity_type=EntityType.PAYMENT_CARD,
                    start=match.start(),
                    end=match.start() + len(raw),
                    text=raw,
                    confidence=confidence,
                    recognizer=self.name,
                    metadata=(("network", network), ("luhn", "valid")),
                )
            )
        return results


class IndonesianBankAccountRecognizer(EntityRecognizerPort):
    """Context-aware recognizer for Indonesian bank accounts (BCA, BRI, Mandiri, BNI, BSI)."""

    @property
    def name(self) -> str:
        return "id_bank_account_context"

    @property
    def entity_type(self) -> EntityType:
        return EntityType.BANK_ACCOUNT

    def detect(self, text: str) -> list[PiiEntity]:
        results: list[PiiEntity] = []
        for match in _BANK_ACCOUNT_RE.finditer(text):
            bank_label = " ".join(match.group("bank").lower().split())
            raw_acct = match.group("acct").rstrip(" -")
            digits = re.sub(r"\D", "", raw_acct)

            min_len, max_len = _BANK_DIGIT_LENGTHS.get(bank_label, (10, 16))
            if not (min_len <= len(digits) <= max_len):
                continue

            # Exclude valid NIKs or Luhn-valid payment cards that happen to sit near bank text
            if len(digits) == 16:
                nik_ok, _ = is_valid_nik(digits)
                if nik_ok:
                    continue
            if _valid_iin_prefix(digits) is not None and luhn_valid(digits):
                continue

            start = match.start("acct")
            end = start + len(raw_acct)
            results.append(
                PiiEntity(
                    entity_type=EntityType.BANK_ACCOUNT,
                    start=start,
                    end=end,
                    text=raw_acct,
                    confidence=0.95,
                    recognizer=self.name,
                    metadata=(("bank_context", bank_label),),
                )
            )
        return results
