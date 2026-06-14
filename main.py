"""
SSL Checker - Verify SSL/TLS certificate validity and details.
"""
import ssl, socket, datetime, sys

class SSLChecker:
    def __init__(self, hostname: str, port: int = 443):
        self.hostname, self.port = hostname, port

    def check(self) -> dict:
        result = {"hostname": self.hostname, "port": self.port}
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((self.hostname, self.port), timeout=10) as sock:
                with ctx.wrap_socket(sock, server_hostname=self.hostname) as ssock:
                    cert = ssock.getpeercert()
                    not_after = cert.get("notAfter", "")
                    if not_after:
                        expiry = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                        result["days_remaining"] = (expiry - datetime.datetime.now()).days
                        result["expired"] = result["days_remaining"] < 0
                        result["alert"] = result["days_remaining"] < 30
                    result["valid"] = True
        except Exception as e:
            result["valid"] = False
            result["error"] = str(e)
        return result

if __name__ == "__main__":
    host = sys.argv[1] if len(sys.argv) > 1 else "google.com"
    data = SSLChecker(host).check()
    print(f"SSL for {host}: valid={data.get('valid')}, days_left={data.get('days_remaining')}")
