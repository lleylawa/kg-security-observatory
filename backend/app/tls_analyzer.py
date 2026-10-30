import certifi
import socket
import ssl
from datetime import datetime, timezone


def analyze_tls(hostname):
    context = ssl.create_default_context(
    cafile=certifi.where()
)

    try:
        with socket.create_connection(
            (hostname, 443), timeout=5
        ) as sock:

            with context.wrap_socket(
                sock, server_hostname=hostname
            ) as secure_sock:

                certificate = secure_sock.getpeercert()
                tls_version = secure_sock.version()

                expiry_string = certificate["notAfter"]

                expiry_timestamp = ssl.cert_time_to_seconds(
                    expiry_string
                )

                expiry_date = datetime.fromtimestamp(
                    expiry_timestamp, tz=timezone.utc
                )

                current_date = datetime.now(timezone.utc)

                days_remaining = (
                    expiry_date - current_date
                ).days

                return {
                    "hostname": hostname,
                    "certificate_valid": True,
                    "tls_version": tls_version,
                    "expiry_date": expiry_date.isoformat(),
                    "days_remaining": days_remaining
                }

    except (ssl.SSLError, OSError, ValueError, KeyError) as error:
        return {
            "hostname": hostname,
            "certificate_valid": False,
            "error": str(error)
        }
