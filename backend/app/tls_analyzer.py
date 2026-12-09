
import socket
import ssl
import certifi

from datetime import datetime, timezone


def analyze_tls(hostname):
    result = {
        "hostname": hostname,
        "certificate_valid": None,
        "tls_version": None,
        "expiry_date": None,
        "days_remaining": None,
        "error_message": None
    }

    context = ssl.create_default_context(
        cafile=certifi.where()
    )

    try:
        with socket.create_connection(
            (hostname, 443),
            timeout=5
        ) as sock:

            with context.wrap_socket(
                sock,
                server_hostname=hostname
            ) as tls_socket:

                certificate = tls_socket.getpeercert()

                expiry_timestamp = ssl.cert_time_to_seconds(
                    certificate["notAfter"]
                )

                expiry_date = datetime.fromtimestamp(
                    expiry_timestamp,
                    tz=timezone.utc
                )

                now = datetime.now(timezone.utc)

                result.update({
                    "certificate_valid": True,
                    "tls_version": tls_socket.version(),
                    "expiry_date": expiry_date.isoformat(),
                    "days_remaining": (expiry_date - now).days
                })

    except ssl.SSLCertVerificationError as error:
        result["certificate_valid"] = False
        result["error_message"] = str(error)

    except (OSError, ValueError, KeyError) as error:
        result["certificate_valid"] = None
        result["error_message"] = str(error)

    return result
