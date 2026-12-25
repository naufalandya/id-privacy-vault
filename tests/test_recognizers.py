"""High-precision Indonesian PII recognizer unit tests and false-positive rejection tests."""

from __future__ import annotations

from id_privacy_vault.domain.entities import EntityType
from id_privacy_vault.infrastructure.recognizers import (
    EmailRecognizer,
    IndonesianAddressRecognizer,
    IndonesianBankAccountRecognizer,
    IndonesianMsisdnRecognizer,
    NikRecognizer,
    NpwpRecognizer,
    PassportRecognizer,
    PaymentCardRecognizer,
    is_valid_nik,
    luhn_valid,
)


def test_nik_validates_male_and_female_plus40_dob_and_provinces() -> None:
    rec = NikRecognizer()
    # 31 = DKI Jakarta, male DOB 15-08-90
    # 96 = Papua Barat Daya, female DOB 12+40=52 -> 12-06-95
    # 32 = Jawa Barat, leap-year Feb 29 (29-02-00)
    text = (
        "NIK pria 3174051508900001, NIK wanita Papua Barat Daya 9601025206950004, "
        "dan kabisat 3273012902000002."
    )
    hits = rec.detect(text)
    assert [h.text for h in hits] == [
        "3174051508900001",
        "9601025206950004",
        "3273012902000002",
    ]
    meta_map = {h.text: dict(h.metadata) for h in hits}
    assert meta_map["3174051508900001"]["gender"] == "M"
    assert meta_map["3174051508900001"]["province_code"] == "31"
    assert meta_map["9601025206950004"]["gender"] == "F"
    assert meta_map["9601025206950004"]["dob_ddmm"] == "1206"
    assert meta_map["9601025206950004"]["province_code"] == "96"


def test_nik_rejects_invalid_16_digit_false_positives() -> None:
    invalid_cases = [
        "9974051508900001",  # Invalid province code 99
        "4074051508900001",  # Non-existent Kemendagri province code 40
        "3100051508900001",  # Regency code 00
        "3174001508900001",  # District code 00
        "3174053002900001",  # Feb 30 impossible date
        "3174052902990001",  # Feb 29 on non-leap year 99
        "3174057205900001",  # Female day 72 -> 32 invalid
        "3174053505900001",  # Male day 35 invalid
        "3174051513900001",  # Month 13 invalid
        "3174051508900000",  # Zero sequence 0000 invalid
    ]
    for candidate in invalid_cases:
        ok, _ = is_valid_nik(candidate)
        assert not ok, f"Expected invalid NIK to be rejected: {candidate}"

    rec = NikRecognizer()
    assert rec.detect(" ".join(invalid_cases)) == []


def test_npwp_15_formatted_unformatted_and_16_unified() -> None:
    rec = NpwpRecognizer()
    text = (
        "NPWP lama 01.234.567.8-012.000, "
        "NPWP tanpa tanda baca 091234567801200, "
        "NPWP16 individu 3174055508920003, "
        "NPWP korporasi 0012345678012000, "
        "serta format titik 3273.0152.0695.0004."
    )
    hits = rec.detect(text)
    found = [h.text for h in hits]
    assert "01.234.567.8-012.000" in found
    assert "091234567801200" in found
    assert "3174055508920003" in found
    assert "0012345678012000" in found
    assert "3273.0152.0695.0004" in found


def test_msisdn_valid_carrier_prefixes_and_rejects_invalid_numbers() -> None:
    rec = IndonesianMsisdnRecognizer()
    text = (
        "Hubungi +62 812-3456-7890, 6281512345678, 0857-9988-7766, 0896 1122 3344, "
        "atau 088123456789. Abaikan 08001234567, 084412345678, 081200000000, 123456789012."
    )
    hits = rec.detect(text)
    assert [h.text for h in hits] == [
        "+62 812-3456-7890",
        "6281512345678",
        "0857-9988-7766",
        "0896 1122 3344",
        "088123456789",
    ]


def test_indonesian_address_detection_and_prose_rejection() -> None:
    rec = IndonesianAddressRecognizer()
    text = (
        "Alamat kantor: Jl. Medan Merdeka Barat No. 21 RT 001/RW 003 "
        "Kel. Gambir Kec. Gambir, Jakarta Pusat 10110; "
        "rumah: Gg. Melati Blok C4 RT 04/RW 02 Bekasi 17113. "
        "Ini adalah Jalan menuju transformasi digital nasional."
    )
    hits = rec.detect(text)
    assert len(hits) == 2
    assert "Jl. Medan Merdeka Barat No. 21" in hits[0].text
    assert "10110" in hits[0].text
    assert "Gg. Melati Blok C4 RT 04/RW 02 Bekasi 17113" == hits[1].text


def test_payment_card_luhn_validation_and_nik_non_collision() -> None:
    rec = PaymentCardRecognizer()
    assert luhn_valid("4539148803436467")
    assert not luhn_valid("4532148803436468")

    # 5171011508900008 -> starts with 51 (Bali NIK & Mastercard prefix)
    # Test valid formatted Visa & Amex vs invalid Luhn
    text = (
        "Visa 4539-1488-0343-6467 dan Amex 3782 822463 10005. "
        "Invalid Luhn 4532-1488-0343-6468 harus diabaikan."
    )
    hits = rec.detect(text)
    assert [h.text for h in hits] == [
        "4539-1488-0343-6467",
        "3782 822463 10005",
    ]


def test_indonesian_bank_account_context_aware_detection() -> None:
    rec = IndonesianBankAccountRecognizer()
    text = (
        "Transfer ke rekening BCA 1234567890, Bank Mandiri 1310012345678, "
        "BRI 001201000123456, BNI 0192837465, dan BSI 7123456789. "
        "Nomor tiket 9988776655 bukan rekening."
    )
    hits = rec.detect(text)
    assert [h.text for h in hits] == [
        "1234567890",
        "1310012345678",
        "001201000123456",
        "0192837465",
        "7123456789",
    ]
    assert all(h.entity_type == EntityType.BANK_ACCOUNT for h in hits)


def test_email_and_passport_recognizers() -> None:
    email_rec = EmailRecognizer()
    passport_rec = PassportRecognizer()

    text = (
        "Surel ratna.dewi@perusahaan.co.id, paspor C8492014, Paspor RI: AA1234567, "
        "Paspor Indonesia: E9988776, paspor invalid a1234567, paspor Ab1234567, "
        "SKU gudang A1234567."
    )
    emails = email_rec.detect(text)
    passports = passport_rec.detect(text)

    assert [e.text for e in emails] == ["ratna.dewi@perusahaan.co.id"]
    assert [p.text for p in passports] == ["C8492014", "AA1234567", "E9988776"]


def test_npwp_and_nik_cooccurrence_does_not_steal_nik() -> None:
    from id_privacy_vault.application.use_cases import _resolve_overlaps

    nik_rec = NikRecognizer()
    npwp_rec = NpwpRecognizer()
    text = "Pembaruan pajak: NPWP 01.234.567.8-012.000 dan NIK 3174051508900001 selesai."
    resolved = _resolve_overlaps(nik_rec.detect(text) + npwp_rec.detect(text))
    assert [(e.entity_type, e.text) for e in resolved] == [
        (EntityType.NPWP, "01.234.567.8-012.000"),
        (EntityType.NIK, "3174051508900001"),
    ]


def test_address_honorifics_and_tricky_figurative_prose_rejection() -> None:
    rec = IndonesianAddressRecognizer()
    text = (
        "Kantor: Jl. H.R. Rasuna Said Kav. C-22, Jakarta Selatan 12940; "
        "cabang: Jl. Prof. Dr. Satrio No. 18 RT 04/RW 02 Jakarta Selatan 12940; "
        "gudang: Jl. Ir. H. Juanda No. 112, Kota Bandung 40132. "
        "Tim membahas jalan tengah agar blok A2 tidak terhambat. "
        "Jalan pintas untuk tiket No. 5 ditolak. "
        "Kompleks permasalahan sistem di Bandung segera dimigrasi."
    )
    hits = rec.detect(text)
    assert [h.text for h in hits] == [
        "Jl. H.R. Rasuna Said Kav. C-22, Jakarta Selatan 12940",
        "Jl. Prof. Dr. Satrio No. 18 RT 04/RW 02 Jakarta Selatan 12940",
        "Jl. Ir. H. Juanda No. 112, Kota Bandung 40132",
    ]


def test_msisdn_rejects_alphanumeric_refs_landlines_and_tollfree() -> None:
    rec = IndonesianMsisdnRecognizer()
    text = (
        "Valid: +62 895-1122-33445 dan 0882 3344 55667. "
        "Abaikan: TRX081234567890, REF6281512345678, 0800-1-500-888, "
        "021-52995000, (022) 4231234, 1500-888."
    )
    hits = rec.detect(text)
    assert [h.text for h in hits] == ["+62 895-1122-33445", "0882 3344 55667"]


def test_bank_account_formatted_numbers_and_length_mismatch_rejection() -> None:
    rec = IndonesianBankAccountRecognizer()
    text = (
        "Valid: BCA 123-456-7890, Mandiri 131-00-7654321-9, BRI 0012-01-000987-50-4, "
        "CIMB 7012 3456 7890. "
        "Invalid length: BCA 12345678, BCA 123456789012, Mandiri 1234567890, BRI 123456789012."
    )
    hits = rec.detect(text)
    assert [h.text for h in hits] == [
        "123-456-7890",
        "131-00-7654321-9",
        "0012-01-000987-50-4",
        "7012 3456 7890",
    ]
