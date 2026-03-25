"""
IOC Record Serializer
=====================

Shared utility for converting an ``IOCRecord`` ORM instance into an
API-friendly dict. Used by both ``LookupService`` and ``RefreshService``
to avoid code duplication.

The ``raw_payload`` field is intentionally excluded from the output — it
is persisted for audit purposes only and is not returned to API callers.
"""


def serialize_ioc_record(record) -> dict:
    """Convert an IOCRecord ORM object into an API-friendly dict.

    Excludes ``raw_payload`` to keep responses lightweight — raw data
    is persisted for audit purposes but not returned to callers.

    Args:
        record: An ``IOCRecord`` ORM instance.

    Returns:
        A flat dict suitable for use as the ``data`` field in an
        ``IOCRecordResponse``.
    """
    return {
        "ioc_type": record.ioc_type,
        "identifier": record.identifier,
        "provider_name": record.provider_name,
        "reputation": record.reputation,
        "harmless_votes": record.harmless_votes,
        "malicious_votes": record.malicious_votes,
        "suspicious_votes": record.suspicious_votes,
        "undetected_votes": record.undetected_votes,
        "timeout_votes": record.timeout_votes,
        "total_votes_harmless": record.total_votes_harmless,
        "total_votes_malicious": record.total_votes_malicious,
        "last_analysis_date": record.last_analysis_date,
        "last_modification_date": record.last_modification_date,
        "normalized_summary": record.normalized_summary,
    }
