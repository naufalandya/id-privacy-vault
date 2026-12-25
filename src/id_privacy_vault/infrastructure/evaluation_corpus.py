"""Comprehensive synthetic Indonesian PII evaluation corpus and hard-negative suite.

Contains 140+ realistic synthetic Indonesian PII entities across all 8 supported entity types
plus 70+ adversarial hard negatives designed to stress-test false-positive rejection:
- Invalid Kemendagri province codes, impossible calendar DOBs (Feb 30, Apr 31, non-leap Feb 29),
  and zero regency/district/sequence codes
- Random 15/16-digit invoice, order, SKU, and alphanumeric telemetry IDs
- Non-carrier prefixes (0800, 0804, 0844, 0861), Indonesian landlines (021, 022, 031),
  call centers (1500-xxx), and degenerate repeated-digit numbers
- Figurative Indonesian prose mentioning "jalan", "blok", "gang", "kompleks", and "perumahan"
- Invalid Luhn 15/16-digit card numbers and bank-account length mismatches
"""

from __future__ import annotations

from dataclasses import dataclass

from id_privacy_vault.domain.entities import EntityType


@dataclass(frozen=True)
class EvaluationSample:
    sample_id: str
    text: str
    expected: dict[EntityType, list[str]]
    hard_negatives: tuple[str, ...] = ()


def build_evaluation_corpus() -> list[EvaluationSample]:
    """Return a realistic synthetic Indonesian enterprise corpus with positives and hard negatives."""
    return [
        # --- 1. KYC & Customer Onboarding (Diverse Provinces, Male + Female +40 DOB) ---
        EvaluationSample(
            sample_id="kyc_dki_male_full",
            text=(
                "Pemohon atas nama Budi Santoso dengan NIK 3174051508900001 dan "
                "NPWP 01.234.567.8-012.000 dapat dihubungi di +62 812-3456-7890 "
                "atau budi.santoso@contoh.co.id."
            ),
            expected={
                EntityType.NIK: ["3174051508900001"],
                EntityType.NPWP: ["01.234.567.8-012.000"],
                EntityType.MSISDN: ["+62 812-3456-7890"],
                EntityType.EMAIL: ["budi.santoso@contoh.co.id"],
            },
        ),
        EvaluationSample(
            sample_id="kyc_jabar_female_plus40_address",
            text=(
                "Data pelanggan perempuan: NIK 3273015206950004 (lahir 12 Juni), "
                "alamat Jl. Asia Afrika No. 88 RT 003/RW 005 Kel. Braga Kec. Sumur Bandung, "
                "Kota Bandung 40111. Kontak 0815-9988-7766."
            ),
            expected={
                EntityType.NIK: ["3273015206950004"],
                EntityType.ID_ADDRESS: [
                    "Jl. Asia Afrika No. 88 RT 003/RW 005 Kel. Braga Kec. Sumur Bandung, Kota Bandung 40111"
                ],
                EntityType.MSISDN: ["0815-9988-7766"],
            },
        ),
        EvaluationSample(
            sample_id="kyc_aceh_sumut_sumbar",
            text=(
                "Verifikasi cabang Sumatra: NIK 1171020503850002 (Aceh), "
                "NIK 1271046107910003 (Medan, perempuan), dan NIK 1371061811880005 (Padang). "
                "Kontak PIC: +62 811-2233-445, 0813 7788 9900, dan 6282199887766."
            ),
            expected={
                EntityType.NIK: [
                    "1171020503850002",
                    "1271046107910003",
                    "1371061811880005",
                ],
                EntityType.MSISDN: [
                    "+62 811-2233-445",
                    "0813 7788 9900",
                    "6282199887766",
                ],
            },
        ),
        EvaluationSample(
            sample_id="kyc_riau_sumsel_lampung_kepri",
            text=(
                "Pendaftaran e-KYC wilayah Sumatra Bagian Selatan & Kepulauan: "
                "KTP 1471084901940001 (Pekanbaru), NIK 1671032405870006 (Palembang), "
                "NIK 1871056712930002 (Bandar Lampung), serta NIK 2171091004960004 (Batam). "
                "Email: ops.sumatra@nusapay.id dan rina.wijaya+kyc@fintech.co.id."
            ),
            expected={
                EntityType.NIK: [
                    "1471084901940001",
                    "1671032405870006",
                    "1871056712930002",
                    "2171091004960004",
                ],
                EntityType.EMAIL: [
                    "ops.sumatra@nusapay.id",
                    "rina.wijaya+kyc@fintech.co.id",
                ],
            },
        ),
        EvaluationSample(
            sample_id="kyc_jateng_diy_jatim_banten_leap_year",
            text=(
                "Pemohon Jawa: NIK 3374012902000001 (kabisat 29 Feb 2000), "
                "NIK 3471026902960003 (kabisat perempuan 29 Feb 1996), "
                "NIK 3578041409820007 (Surabaya), dan NIK 3674035803990002 (Tangerang Selatan). "
                "HP: 0822-4567-8901, +6282311223344, 0851-5566-7788."
            ),
            expected={
                EntityType.NIK: [
                    "3374012902000001",
                    "3471026902960003",
                    "3578041409820007",
                    "3674035803990002",
                ],
                EntityType.MSISDN: [
                    "0822-4567-8901",
                    "+6282311223344",
                    "0851-5566-7788",
                ],
            },
        ),
        EvaluationSample(
            sample_id="kyc_bali_ntb_kalimantan_non_card_collision",
            text=(
                "Validasi nasabah Bali, NTB & Kalimantan (uji non-kolisi Mastercard/GPN): "
                "NIK 5171011508900008 (Denpasar), NIK 5271025307910004 (Mataram), "
                "NIK 6171032204860009 (Pontianak), dan NIK 6471056410940001 (Balikpapan). "
                "Telp aktif: 0852-3344-5566 dan +62-853-8899-0011."
            ),
            expected={
                EntityType.NIK: [
                    "5171011508900008",
                    "5271025307910004",
                    "6171032204860009",
                    "6471056410940001",
                ],
                EntityType.MSISDN: [
                    "0852-3344-5566",
                    "+62-853-8899-0011",
                ],
            },
        ),
        EvaluationSample(
            sample_id="kyc_sulawesi_maluku_papua_pemekaran",
            text=(
                "Registrasi Indonesia Timur: NIK 7171041102890002 (Manado), "
                "NIK 7371065908930005 (Makassar), NIK 8171010706840003 (Ambon), "
                "NIK 9171024805970006 (Jayapura), NIK 9271011903920001 (Sorong), "
                "NIK 9501025511900004 (Papua Pegunungan), dan NIK 9601032109880007 (Papua Barat Daya)."
            ),
            expected={
                EntityType.NIK: [
                    "7171041102890002",
                    "7371065908930005",
                    "8171010706840003",
                    "9171024805970006",
                    "9271011903920001",
                    "9501025511900004",
                    "9601032109880007",
                ],
            },
        ),
        # --- 2. NPWP (Legacy 15 Formatted/Unformatted, Unified NIK-NPWP16, Corporate 0-Padded) ---
        EvaluationSample(
            sample_id="tax_npwp_mixed_cooccurrence_with_nik",
            text=(
                "Pembaruan data pajak: NPWP 02.345.678.9-014.000 dan NIK 3173041708890002 "
                "harus dipadankan dengan NPWP 09.876.543.2-411.001 milik cabang."
            ),
            expected={
                EntityType.NPWP: [
                    "02.345.678.9-014.000",
                    "09.876.543.2-411.001",
                ],
                EntityType.NIK: ["3173041708890002"],
            },
        ),
        EvaluationSample(
            sample_id="tax_npwp15_formatted_and_unformatted",
            text=(
                "Lampiran SPT Tahunan: NPWP 31.456.789.0-021.000, NPWP 45.678.901.2-054.002, "
                "dan NPWP 72.111.222.3-501.000. Untuk wajib pajak 091234567801200 serta "
                "Tax ID 145678901203300 dan DJP 223344556607700, bukti potong telah terbit."
            ),
            expected={
                EntityType.NPWP: [
                    "31.456.789.0-021.000",
                    "45.678.901.2-054.002",
                    "72.111.222.3-501.000",
                    "091234567801200",
                    "145678901203300",
                    "223344556607700",
                ],
            },
        ),
        EvaluationSample(
            sample_id="tax_npwp16_unified_and_corporate",
            text=(
                "Pemadanan PMK 112/2022: NPWP16 3578026504880002, Nomor Pajak 3174055508920003, "
                "format titik 3273.0152.0695.0004 dan 3374.0218.0786.0005. "
                "Faktur pajak korporasi: NPWP 0012345678012000, NPWP16 0098765432411000, "
                "serta format titik korporasi 0023.4567.8901.4000 dan NPWP tanpa tanda baca 334455667708800."
            ),
            expected={
                EntityType.NPWP: [
                    "3578026504880002",
                    "3174055508920003",
                    "3273.0152.0695.0004",
                    "3374.0218.0786.0005",
                    "0012345678012000",
                    "0098765432411000",
                    "0023.4567.8901.4000",
                    "334455667708800",
                ],
            },
        ),
        EvaluationSample(
            sample_id="tax_npwp_invoice_and_contact",
            text=(
                "Tagihan e-Faktur NPWP 80.123.456.7-609.000 dan NPWP16 3671021205910002 "
                "dikirim ke tax.desk@pt-makmur.co.id serta finance@aksara.id."
            ),
            expected={
                EntityType.NPWP: [
                    "80.123.456.7-609.000",
                    "3671021205910002",
                ],
                EntityType.EMAIL: [
                    "tax.desk@pt-makmur.co.id",
                    "finance@aksara.id",
                ],
            },
        ),
        # --- 3. MSISDN Across All Major Indonesian Cellular Operator Prefix Ranges ---
        EvaluationSample(
            sample_id="telecom_multi_operator_prefixes_batch1",
            text=(
                "Daftar kontak darurat NOC jalur utama: 0814-2233-4455, +62 816-7788-9900, "
                "6285512345678, 0856 3344 5566, 0857-9988-7766, +6285811223344. "
                "Jalur cadangan regional: 0817-1234-567, +62 818-2345-6789, 081934567890, 0859-4455-6677, "
                "0877 5566 7788, 6287866778899, 0831-2233-4455, +62 838-9900-1122."
            ),
            expected={
                EntityType.MSISDN: [
                    "0814-2233-4455",
                    "+62 816-7788-9900",
                    "6285512345678",
                    "0856 3344 5566",
                    "0857-9988-7766",
                    "+6285811223344",
                    "0817-1234-567",
                    "+62 818-2345-6789",
                    "081934567890",
                    "0859-4455-6677",
                    "0877 5566 7788",
                    "6287866778899",
                    "0831-2233-4455",
                    "+62 838-9900-1122",
                ],
            },
        ),
        EvaluationSample(
            sample_id="telecom_multi_operator_prefixes_batch2",
            text=(
                "Hotline mitra lapangan (12-13 digit): 0895-1122-33445, +62 896-2233-4455, 089988776655; "
                "tim pemulihan: 0881-2233-4455, 0882 3344 55667, dan 6288899001122."
            ),
            expected={
                EntityType.MSISDN: [
                    "0895-1122-33445",
                    "+62 896-2233-4455",
                    "089988776655",
                    "0881-2233-4455",
                    "0882 3344 55667",
                    "6288899001122",
                ],
            },
        ),
        # --- 4. Structured Indonesian Street Addresses (Honorifics, Gg., Perum., Komp., RT/RW, Postal) ---
        EvaluationSample(
            sample_id="address_jakarta_honorifics_and_cbds",
            text=(
                "Kantor pusat: Jalan Jenderal Sudirman Kav. 52-53 RT 05/RW 03 Jakarta Selatan 12190; "
                "cabang Kuningan: Jl. H.R. Rasuna Said Kav. C-22, Kel. Karet Kuningan, Kec. Setiabudi, Jakarta Selatan 12940; "
                "cabang Thamrin: Jl. K.H. Wahid Hasyim No. 89 RT 001/RW 004 Jakarta Pusat 10240."
            ),
            expected={
                EntityType.ID_ADDRESS: [
                    "Jalan Jenderal Sudirman Kav. 52-53 RT 05/RW 03 Jakarta Selatan 12190",
                    "Jl. H.R. Rasuna Said Kav. C-22, Kel. Karet Kuningan, Kec. Setiabudi, Jakarta Selatan 12940",
                    "Jl. K.H. Wahid Hasyim No. 89 RT 001/RW 004 Jakarta Pusat 10240",
                ],
            },
        ),
        EvaluationSample(
            sample_id="address_prof_dr_ir_letjen_streets",
            text=(
                "Pengiriman dokumen: Jl. Prof. Dr. Satrio No. 18 RT 004/RW 002 Jakarta Selatan 12940; "
                "gudang barat: Jl. Letjen S. Parman No. 28, Kel. Tanjung Duren Selatan, Jakarta Barat 11470; "
                "cabang Surabaya: Jl. Dr. Sutomo No. 45 RT 02/RW 06 Surabaya 60264; "
                "cabang Bandung: Jl. Ir. H. Juanda No. 112, Kota Bandung 40132."
            ),
            expected={
                EntityType.ID_ADDRESS: [
                    "Jl. Prof. Dr. Satrio No. 18 RT 004/RW 002 Jakarta Selatan 12940",
                    "Jl. Letjen S. Parman No. 28, Kel. Tanjung Duren Selatan, Jakarta Barat 11470",
                    "Jl. Dr. Sutomo No. 45 RT 02/RW 06 Surabaya 60264",
                    "Jl. Ir. H. Juanda No. 112, Kota Bandung 40132",
                ],
            },
        ),
        EvaluationSample(
            sample_id="address_gang_perum_komp_regional",
            text=(
                "Domisili pemohon: Gg. Melati Blok C4 RT 04/RW 02 Bekasi 17113; "
                "alamat alternatif: Gang Mawar No. 12A RT 01/RW 03 Kel. Cipete Selatan Kec. Cilandak Jakarta Selatan 12410; "
                "cluster: Perum. Griya Asri Blok B2 No. 17 RT 006/RW 008 Depok 16415; "
                "kompleks: Komp. Taman Surya Blok D5 No. 9, Tangerang Selatan 15310."
            ),
            expected={
                EntityType.ID_ADDRESS: [
                    "Gg. Melati Blok C4 RT 04/RW 02 Bekasi 17113",
                    "Gang Mawar No. 12A RT 01/RW 03 Kel. Cipete Selatan Kec. Cilandak Jakarta Selatan 12410",
                    "Perum. Griya Asri Blok B2 No. 17 RT 006/RW 008 Depok 16415",
                    "Komp. Taman Surya Blok D5 No. 9, Tangerang Selatan 15310",
                ],
            },
        ),
        EvaluationSample(
            sample_id="address_outer_islands_with_mixed_pii",
            text=(
                "Alamat pelanggan Medan: Jln. Gatot Subroto No. 108, Kel. Sei Sikambing, Medan 20122 dan HP +62 812-6677-8899. "
                "Cabang Yogyakarta: Jl. Malioboro No. 56 RT 03/RW 01 Yogyakarta 55271. "
                "Cabang Makassar: Jl. Ahmad Yani No. 19, Kec. Ujung Pandang, Makassar 90174. "
                "Cabang Denpasar: Jl. Sunset Road No. 88X, Badung 80361."
            ),
            expected={
                EntityType.ID_ADDRESS: [
                    "Jln. Gatot Subroto No. 108, Kel. Sei Sikambing, Medan 20122",
                    "Jl. Malioboro No. 56 RT 03/RW 01 Yogyakarta 55271",
                    "Jl. Ahmad Yani No. 19, Kec. Ujung Pandang, Makassar 90174",
                    "Jl. Sunset Road No. 88X, Badung 80361",
                ],
                EntityType.MSISDN: ["+62 812-6677-8899"],
            },
        ),
        # --- 5. Financial PII: Luhn-Validated Payment Cards (Visa, MC, Amex, JCB, Discover, GPN) ---
        EvaluationSample(
            sample_id="finance_cards_visa_mc_amex",
            text=(
                "Audit transaksi kartu korporat: Visa 4539-1488-0343-6467, "
                "Visa 4111-1111-1111-1111, Visa 4532 0151 1283 0366, "
                "kartu kredit 4916389012345676, Mastercard 5500-0000-0000-0004, "
                "Mastercard 5105 1051 0510 5100, serta Amex 3782 822463 10005."
            ),
            expected={
                EntityType.PAYMENT_CARD: [
                    "4539-1488-0343-6467",
                    "4111-1111-1111-1111",
                    "4532 0151 1283 0366",
                    "4916389012345676",
                    "5500-0000-0000-0004",
                    "5105 1051 0510 5100",
                    "3782 822463 10005",
                ],
            },
        ),
        EvaluationSample(
            sample_id="finance_cards_mc2_amex2_jcb_discover_gpn",
            text=(
                "Rekonsiliasi gateway pembayaran: Mastercard 5200-8282-8282-8210, "
                "Mastercard 2221 0000 0000 0009, Amex 3400-000000-00009, "
                "JCB 3528-0000-0000-0007, JCB 3566 0020 2036 0505, "
                "Discover 6011-1111-1111-1117, dan kartu debit GPN 6221-2600-0000-0000."
            ),
            expected={
                EntityType.PAYMENT_CARD: [
                    "5200-8282-8282-8210",
                    "2221 0000 0000 0009",
                    "3400-000000-00009",
                    "3528-0000-0000-0007",
                    "3566 0020 2036 0505",
                    "6011-1111-1111-1117",
                    "6221-2600-0000-0000",
                ],
            },
        ),
        # --- 6. Indonesian Bank Accounts Across Major Banks ---
        EvaluationSample(
            sample_id="finance_banks_tier1_plain_and_formatted",
            text=(
                "Pencairan dana ke rekening BCA 1234567890, BCA 123-456-7890, "
                "Bank Mandiri 1310012345678, Mandiri 131-00-7654321-9, "
                "BRI 001201000123456, BRI 0012-01-000987-50-4, "
                "BNI 0192837465, BSI 7123456789, dan Bank Syariah Indonesia 7098765432."
            ),
            expected={
                EntityType.BANK_ACCOUNT: [
                    "1234567890",
                    "123-456-7890",
                    "1310012345678",
                    "131-00-7654321-9",
                    "001201000123456",
                    "0012-01-000987-50-4",
                    "0192837465",
                    "7123456789",
                    "7098765432",
                ],
            },
        ),
        EvaluationSample(
            sample_id="finance_banks_tier2_and_generic_labels",
            text=(
                "Daftar rekening vendor: CIMB Niaga 701234567890, CIMB 7012 3456 7890, "
                "Permata 4100123456, Danamon 3510987654, BTN 0001201500123456, "
                "OCBC NISP 190810012345, Maybank 2011223344, Jenius 90012345678, "
                "serta No. Rek: 8810293847."
            ),
            expected={
                EntityType.BANK_ACCOUNT: [
                    "701234567890",
                    "7012 3456 7890",
                    "4100123456",
                    "3510987654",
                    "0001201500123456",
                    "190810012345",
                    "2011223344",
                    "90012345678",
                    "8810293847",
                ],
            },
        ),
        # --- 7. Emails & Passports (Enterprise, Gov, Academic, Travel Desk) ---
        EvaluationSample(
            sample_id="travel_passports_and_emails_batch1",
            text=(
                "Manifest perjalanan dinas: paspor C8492014 (sinta@mail.id), "
                "No. Paspor E1234567 (andi_pratama@bank-nasional.co.id), "
                "Nomor Paspor: X9876543 (dewi.lestari@kementerian.go.id), "
                "Paspor RI: A4455667 (hendra@univ.ac.id), "
                "passport B7788990 (maya-sari@yayasan.or.id), dan "
                "imigrasi D3344556 (support.id@cloud-platform.io)."
            ),
            expected={
                EntityType.PASSPORT: [
                    "C8492014",
                    "E1234567",
                    "X9876543",
                    "A4455667",
                    "B7788990",
                    "D3344556",
                ],
                EntityType.EMAIL: [
                    "sinta@mail.id",
                    "andi_pratama@bank-nasional.co.id",
                    "dewi.lestari@kementerian.go.id",
                    "hendra@univ.ac.id",
                    "maya-sari@yayasan.or.id",
                    "support.id@cloud-platform.io",
                ],
            },
        ),
        EvaluationSample(
            sample_id="travel_passports_and_emails_batch2",
            text=(
                "Konfirmasi tiket internasional: paspor AA1234567 (yusuf.hakim@logistik.co.id), "
                "No. Paspor AB7654321 (nabila.putri@ekonomi.id), "
                "passport SG908172 (regional.ops@apac-corp.com), "
                "Paspor Indonesia: MY445566 (audit_team@secure-vault.id), "
                "Nomor Paspor US1122334 (compliance+2026@enterprise.co.id), dan "
                "paspor C5566778 (diana.kusuma@sub.domain.co.id)."
            ),
            expected={
                EntityType.PASSPORT: [
                    "AA1234567",
                    "AB7654321",
                    "SG908172",
                    "MY445566",
                    "US1122334",
                    "C5566778",
                ],
                EntityType.EMAIL: [
                    "yusuf.hakim@logistik.co.id",
                    "nabila.putri@ekonomi.id",
                    "regional.ops@apac-corp.com",
                    "audit_team@secure-vault.id",
                    "compliance+2026@enterprise.co.id",
                    "diana.kusuma@sub.domain.co.id",
                ],
            },
        ),
        # --- 8. Hard Negatives Suite (72 Distinct Adversarial Traps, Zero Expected PII) ---
        EvaluationSample(
            sample_id="hard_neg_invalid_nik_provinces",
            text=(
                "Kode inventaris 16 digit dengan kode provinsi tidak valid: "
                "0074051508900001, 0174051508900001, 1074051508900001, 2074051508900001, "
                "3074051508900001, 4074051508900001, 5074051508900001, 6074051508900001, "
                "9074051508900001, dan 9974051508900001."
            ),
            expected={},
            hard_negatives=(
                "nik_invalid_prov_00",
                "nik_invalid_prov_01",
                "nik_invalid_prov_10",
                "nik_invalid_prov_20",
                "nik_invalid_prov_30",
                "nik_invalid_prov_40",
                "nik_invalid_prov_50",
                "nik_invalid_prov_60",
                "nik_invalid_prov_90",
                "nik_invalid_prov_99",
            ),
        ),
        EvaluationSample(
            sample_id="hard_neg_invalid_nik_calendar_and_structure",
            text=(
                "ID transaksi gagal validasi kalender/struktur NIK: "
                "3174053002900001 (30 Feb), 3174053102900001 (31 Feb), "
                "3174057002900001 (perempuan 30 Feb), 3174052902990001 (29 Feb non-kabisat), "
                "3174056902970001 (perempuan 29 Feb non-kabisat), 3273013104900001 (31 April), "
                "3578023106880001 (31 Juni), 3374017109920001 (perempuan 31 Sep), "
                "3174050008900001 (hari 00), 3174053508900001 (hari 35), "
                "3174057208900001 (hari 72), 3174051513900001 (bulan 13), "
                "3100051508900001 (kabupaten 00), 3174001508900001 (kecamatan 00), "
                "dan 3174051508900000 (urutan 0000)."
            ),
            expected={},
            hard_negatives=(
                "nik_feb_30",
                "nik_feb_31",
                "nik_female_feb_30",
                "nik_non_leap_feb_29",
                "nik_female_non_leap_feb_29",
                "nik_apr_31",
                "nik_jun_31",
                "nik_female_sep_31",
                "nik_day_00",
                "nik_day_35",
                "nik_day_72",
                "nik_month_13",
                "nik_regency_00",
                "nik_district_00",
                "nik_seq_0000",
            ),
        ),
        EvaluationSample(
            sample_id="hard_neg_invoices_orders_and_invalid_npwp",
            text=(
                "Referensi ERP: INV-2026041599887766, ORD-9876543210123456, "
                "nomor batch 8812345678901234, kode resi 0098765432101234, "
                "nomor pesanan 150020260415999, format kosong 00.000.000.0-000.000, "
                "kode prefix salah 00.123.456.7-012.000, NPWP 9999051508900001, "
                "kode alfanumerik TRX081234567890 dan REF6281512345678."
            ),
            expected={},
            hard_negatives=(
                "inv_16digit",
                "ord_16digit",
                "batch_16digit",
                "resi_16digit_no_npwp_ctx",
                "order_15digit_no_npwp_ctx",
                "npwp_all_zeros",
                "npwp_prefix_00",
                "npwp16_invalid_with_ctx",
                "alnum_trx_msisdn_like",
                "alnum_ref_msisdn_like",
            ),
        ),
        EvaluationSample(
            sample_id="hard_neg_non_carrier_landline_and_degenerate_phones",
            text=(
                "Layanan bebas pulsa & telepon kabel: 0800-1-500-888, 08001234567, "
                "0804-1-800-800, 0807-1-500-123, prefix tidak dialokasikan 0844-1234-5678, "
                "0861-2345-6789, 0870-1122-3344, +62 840-1234-5678, "
                "PSTN 021-52995000, (022) 4231234, 031-5345678, call center 1500-888, "
                "nomor degeneratif 081200000000, 081211111111, terlalu pendek 081234567, "
                "dan terlalu panjang 08123456789012."
            ),
            expected={},
            hard_negatives=(
                "tollfree_0800_dashed",
                "tollfree_0800_plain",
                "nongeo_0804",
                "nongeo_0807",
                "unallocated_0844",
                "unallocated_0861",
                "unallocated_0870",
                "unallocated_plus62_840",
                "landline_021",
                "landline_022",
                "landline_031",
                "callcenter_1500",
                "degenerate_zeros",
                "degenerate_ones",
                "phone_too_short",
                "phone_too_long",
            ),
        ),
        EvaluationSample(
            sample_id="hard_neg_figurative_indonesian_prose",
            text=(
                "Jalan menuju transformasi digital nasional membutuhkan kolaborasi lintas unit. "
                "Kita mencari jalan keluar untuk masalah operasional di Jakarta. "
                "Tim produk membahas jalan tengah agar blok A2 pada diagram arsitektur tidak terhambat. "
                "Jalan pintas untuk tiket No. 5 tidak diperbolehkan dalam SOP audit. "
                "Jalan cerita laporan kuartal keempat sudah disetujui manajemen. "
                "Kompleks permasalahan sistem lama di Bandung memerlukan migrasi bertahap. "
                "Pembangunan jalan tol Jakarta-Bandung sepanjang 150 km terus dipantau. "
                "Program perumahan karyawan akan diumumkan pada rapat di Surabaya bulan depan. "
                "Gangguan jaringan di area Bekasi berhasil dipulihkan dalam 12 menit. "
                "Blok kode autentikasi nomor 14 telah diperbarui oleh tim keamanan."
            ),
            expected={},
            hard_negatives=(
                "prose_jalan_menuju",
                "prose_jalan_keluar_jakarta",
                "prose_jalan_tengah_blok_a2",
                "prose_jalan_pintas_no_5",
                "prose_jalan_cerita",
                "prose_kompleks_permasalahan_bandung",
                "prose_jalan_tol_jakarta_bandung",
                "prose_perumahan_karyawan_surabaya",
                "prose_gangguan_bekasi",
                "prose_blok_kode_nomor_14",
            ),
        ),
        EvaluationSample(
            sample_id="hard_neg_invalid_luhn_cards_and_non_pii_codes",
            text=(
                "Uji penolakan kartu invalid Luhn: 4539-1488-0343-6468, 4111 1111 1111 1112, "
                "5500-0000-0000-0005, 5105-1051-0510-5101, 3782 822463 10006, "
                "3528-0000-0000-0008, 6221-2600-0000-0001, dan non-IIN 9123-4567-8901-2345. "
                "Kode gudang SKU A1234567, Batch C8492014, Model AB123456, "
                "Tiket 9988776655, BCA 12345678 (8 digit), BCA 123456789012 (12 digit), "
                "Mandiri 1234567890 (10 digit), BRI 123456789012 (12 digit), "
                "paspor a1234567 (huruf kecil), serta surel rusak user@localhost dan kontak@@contoh.id."
            ),
            expected={},
            hard_negatives=(
                "luhn_fail_visa_1",
                "luhn_fail_visa_2",
                "luhn_fail_mc_1",
                "luhn_fail_mc_2",
                "luhn_fail_amex",
                "luhn_fail_jcb",
                "luhn_fail_gpn",
                "card_non_iin_9xxx",
                "sku_a1234567",
                "batch_c8492014",
                "model_ab123456",
                "ticket_9988776655",
                "bca_wrong_len_8",
                "bca_wrong_len_12",
                "mandiri_wrong_len_10",
                "bri_wrong_len_12",
                "passport_lowercase",
                "email_no_tld",
                "email_double_at",
            ),
        ),
    ]
