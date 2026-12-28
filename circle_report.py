"""Hash-bound local review, not a generic PDF/opinion parser or live discovery.

Reviewed 2026-12-27: official Circle transparency index linked the November PDF
below (latest USDC month listed, not EURC). Trusted read_file and Ghostscript
extracted the complete PDF; all seven pages were rendered and visually reviewed,
including Deloitte's letterhead/signature, dates, complete unmodified opinion,
management assertion, both dates' tables, Base scope and all notes.
This technical evidence review is not owner approval or a trading permit.
Any new bytes (including a reissued PDF at the same URL) require a new review.
No external programs, PDF parser, network or filesystem access at runtime.
"""

import hashlib
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta


@dataclass(frozen=True)
class _Review:
    sha256: str
    url: str
    measurement_at: datetime
    report_at: datetime
    reserve_usd: int
    liabilities_usdc: int
    asset: str
    currency: str
    auditor: str
    opinion: str


_REVIEW = _Review(
    sha256="d8bd33e9f23c1ec576170fd639fe612752f741df9334dae75c82f40de21f96d3",
    url=(
        "https://6778953.fs1.hubspotusercontent-na1.net/hubfs/6778953/"
        "USDCAttestationReports/2026/"
        "2026%20USDC_Examination%20Report%20November%2026.pdf"
    ),
    measurement_at=datetime(2026, 11, 30, 23, 59, tzinfo=UTC),
    # PDF gives a calendar date, not a publication timestamp.
    report_at=datetime(2026, 12, 22, tzinfo=UTC),
    reserve_usd=68_097_666_030,
    liabilities_usdc=68_019_310_326,
    asset="USDC",
    currency="USD",
    auditor="Deloitte & Touche LLP",
    opinion="unqualified",
)

# Verbatim wording, line breaks normalized; page numbers are 1-based PDF pages.
_OPINION = (
    "In our opinion, management’s assertion that the Fair Value of Assets Held "
    "in USDC Reserve is equal to or greater than USDC in Circulation as of the "
    "Report Dates in accordance with the criteria defined in the accompanying "
    "USDC Reserve Report is fairly stated, in all material respects."
)
_EXCERPTS = (
    (1, "opinion", _OPINION),
    (1, "auditor", "Deloitte & Touche LLP"),
    (1, "report_date", "December 22, 2026"),
    (2, "measurement_scope", (
        "Circle Internet Group, Inc. (“Circle Group”) is responsible for the "
        "completeness, accuracy and validity of the USDC Reserve Report "
        "(“the Report”) as of November 13, 2026 and November 30, 2026 at 11:59pm "
        "Coordinated Universal Time (the “Report Dates”)."
    )),
    (2, "table_dates", "Report Dates | November 13, 2026 | November 30, 2026"),
    (2, "table_liabilities", (
        "USDC in Circulation (as defined in the criteria below) | "
        "67,741,905,084 | 68,019,310,326"
    )),
    (2, "table_reserves", (
        "Fair Value of Assets Held in USDC Reserve "
        "(as defined in the criteria below) | "
        "$ 67,820,150,836 | $ 68,097,666,030"
    )),
    (2, "base_scope", (
        "USDC Approved Blockchains are Algorand, Aptos, Arbitrum One, Arc, "
        "Avalanche C-Chain, Base, Celo, Codex, Cronos,"
    )),
    (6, "reserve_total", (
        "TOTAL USDC RESERVE ASSETS AS OF NOVEMBER 30, 2026 | 68,097,666,030"
    )),
)


def verify(pdf: bytes, url: str, now: datetime) -> dict:
    """Evidence for risk_evidence.reserve_evidence(fetch, now).

    Call verify(fetch(selected_url), selected_url, now) AFTER live latest-report
    discovery. Only backing_verified=True with empty reasons is success. This
    cannot establish that the reviewed November report remains the latest one.
    No filename dates or issuer website balances are used for freshness/backing.
    All denied documents return no purported reserve amounts/opinion/excerpts.
    """
    result = {"report_url": url, "backing_verified": False, "reasons": []}
    reasons = result["reasons"]
    if not isinstance(pdf, bytes) or not pdf.startswith(b"%PDF-"):
        reasons.append("USDC_ATTESTATION_INVALID_PDF")
        return result
    result.update(sha256=hashlib.sha256(pdf).hexdigest(), bytes=len(pdf))
    review = _REVIEW
    if result["sha256"] != review.sha256:
        reasons.append("USDC_ATTESTATION_UNREVIEWED")
    if url != review.url:
        reasons.append("USDC_ATTESTATION_SOURCE_MISMATCH")
    if reasons:
        return result
    if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
        reasons.append("USDC_ATTESTATION_INVALID_NOW")
        return result
    if (
        review.asset != "USDC"
        or review.currency != "USD"
        or review.auditor != "Deloitte & Touche LLP"
        or review.opinion != "unqualified"
        or type(review.reserve_usd) is not int
        or type(review.liabilities_usdc) is not int
        or not 0 < review.liabilities_usdc <= review.reserve_usd
        or review.measurement_at.tzinfo is None
        or review.report_at.tzinfo is None
        or review.measurement_at > review.report_at
    ):
        reasons.append("USDC_ATTESTATION_REVIEW_INVALID")
        return result
    now = now.astimezone(UTC)
    age = now - review.measurement_at
    if age < timedelta(0) or now.date() < review.report_at.date():
        reasons.append("USDC_ATTESTATION_FUTURE")
    elif age > timedelta(days=75):
        reasons.append("USDC_ATTESTATION_STALE")
    if reasons:
        return result
    result.update(
        backing_verified=True,
        verification_method="local_hash_bound_pdf_review",
        reviewed_on="2026-12-27",
        discovery_url="https://www.circle.com/transparency",
        measurement_at=review.measurement_at.isoformat(),
        report_date=review.report_at.date().isoformat(),
        age_seconds=age.total_seconds(),
        max_age_days=75,
        asset=review.asset,
        currency=review.currency,
        reserve_assets_usd=str(review.reserve_usd),
        circulating_liabilities_usdc=str(review.liabilities_usdc),
        surplus_usd=str(review.reserve_usd - review.liabilities_usdc),
        auditor=review.auditor,
        opinion=review.opinion,
        excerpts=[{"page": page, "kind": kind, "text": text}
                  for page, kind, text in _EXCERPTS],
        excerpt_format="Verbatim wording; whitespace normalized; | separates table cells.",
        scope=("Aggregate USDC reserve assertion, including Base among approved "
               "blockchains; circulation per report criteria, not total corporate "
               "liabilities, not proof of Base availability or future solvency."),
    )
    return result
