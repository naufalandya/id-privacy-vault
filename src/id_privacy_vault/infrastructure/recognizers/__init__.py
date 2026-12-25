"""High-precision Indonesian and enterprise PII recognizers."""

from id_privacy_vault.domain.ports import EntityRecognizerPort
from id_privacy_vault.infrastructure.recognizers.address import IndonesianAddressRecognizer
from id_privacy_vault.infrastructure.recognizers.contact import (
    EmailRecognizer,
    PassportRecognizer,
)
from id_privacy_vault.infrastructure.recognizers.financial import (
    IndonesianBankAccountRecognizer,
    PaymentCardRecognizer,
    luhn_valid,
)
from id_privacy_vault.infrastructure.recognizers.msisdn import (
    VALID_ID_MOBILE_PREFIXES,
    IndonesianMsisdnRecognizer,
)
from id_privacy_vault.infrastructure.recognizers.nik import (
    KEMENDAGRI_PROVINCE_CODES,
    NikRecognizer,
    is_valid_nik,
)
from id_privacy_vault.infrastructure.recognizers.npwp import NpwpRecognizer


def build_default_recognizers() -> list[EntityRecognizerPort]:
    """Build the default suite of high-precision Indonesian PII recognizers."""
    return [
        NikRecognizer(),
        NpwpRecognizer(),
        IndonesianMsisdnRecognizer(),
        IndonesianAddressRecognizer(),
        PaymentCardRecognizer(),
        IndonesianBankAccountRecognizer(),
        EmailRecognizer(),
        PassportRecognizer(),
    ]


__all__ = [
    "EmailRecognizer",
    "IndonesianAddressRecognizer",
    "IndonesianBankAccountRecognizer",
    "IndonesianMsisdnRecognizer",
    "KEMENDAGRI_PROVINCE_CODES",
    "NikRecognizer",
    "NpwpRecognizer",
    "PassportRecognizer",
    "PaymentCardRecognizer",
    "VALID_ID_MOBILE_PREFIXES",
    "build_default_recognizers",
    "is_valid_nik",
    "luhn_valid",
]
