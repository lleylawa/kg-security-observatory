
from .security_analyzer import analyze_headers


def create_security_report(hostname, headers, tls_result):
    header_results = analyze_headers(headers)

    present_count = sum(
        value == "Present"
        for value in header_results.values()
    )

    missing_count = len(header_results) - present_count

    return {
        "hostname": hostname,
        "https": {
            "certificate_valid": tls_result.get("certificate_valid"),
            "tls_version": tls_result.get("tls_version"),
            "expiry_date": tls_result.get("expiry_date"),
            "days_remaining": tls_result.get("days_remaining")
        },
        "security_headers": header_results,
        "summary": {
            "headers_present": present_count,
            "headers_missing": missing_count,
            "headers_checked": len(header_results)
        }
    }
