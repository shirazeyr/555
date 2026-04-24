import aiohttp
import ssl
import socket
import asyncio
from datetime import datetime
from cryptography import x509
from cryptography.hazmat.backends import default_backend

class VulnChecker:
    def __init__(self, reporter):
        self.reporter = reporter
        self.sensitive_paths = [
            '/.env', '/.git/', '/config.php', '/wp-config.php', '/admin/',
            '/wp-admin/', '/.htaccess', '/.git/config', '/api/v1/', '/swagger.json',
            '/robots.txt'
        ]

    async def check_security_headers(self, session, url):
        self.reporter.print_status(f"در حال بررسی هدرهای امنیتی برای {url}...", "info")
        results = {}
        try:
            async with session.get(url, timeout=10) as response:
                headers = response.headers

                required_headers = [
                    'Strict-Transport-Security',
                    'Content-Security-Policy',
                    'X-Frame-Options',
                    'X-Content-Type-Options',
                    'X-XSS-Protection',
                    'Referrer-Policy'
                ]

                for header in required_headers:
                    if header in headers:
                        results[header] = headers[header]
                        self.reporter.print_status(f"هدر یافت شد: {header}", "success")
                    else:
                        results[header] = "MISSING"
                        self.reporter.print_status(f"هدر مفقود است: {header}", "warning")
        except Exception as e:
            self.reporter.print_status(f"خطا در بررسی هدرها: {str(e)}", "error")
        return results

    async def check_single_path(self, session, target_url):
        try:
            async with session.get(target_url, timeout=5) as response:
                if response.status == 200:
                    self.reporter.print_status(f"مسیر حساس احتمالی پیدا شد: {target_url}", "warning")
                    return {"url": target_url, "status": 200}
        except:
            pass
        return None

    async def check_sensitive_paths(self, session, url, custom_wordlist=None):
        self.reporter.print_status(f"در حال بررسی مسیرهای حساس برای {url}...", "info")
        paths = self.sensitive_paths
        if custom_wordlist:
            try:
                with open(custom_wordlist, 'r') as f:
                    paths = list(set(paths + [line.strip() for line in f if line.strip()]))
            except Exception as e:
                self.reporter.print_status(f"خطا در خواندن Wordlist: {str(e)}", "error")

        tasks = []
        for path in paths:
            target_url = f"{url.rstrip('/')}{path if path.startswith('/') else '/' + path}"
            tasks.append(self.check_single_path(session, target_url))

        results = await asyncio.gather(*tasks)
        return [r for r in results if r]

    async def check_robots_txt(self, session, url):
        self.reporter.print_status(f"در حال بررسی robots.txt برای {url}...", "info")
        target_url = f"{url.rstrip('/')}/robots.txt"
        try:
            async with session.get(target_url, timeout=5) as response:
                if response.status == 200:
                    text = await response.text()
                    disallowed = [line for line in text.split('\n') if line.startswith('Disallow:')]
                    if disallowed:
                        self.reporter.print_status(f"مسیرهای Disallow در robots.txt یافت شد: {len(disallowed)} مورد", "warning")
                        return {"status": "found", "disallowed_count": len(disallowed), "content": text}
                    return {"status": "found", "content": text}
                else:
                    return {"status": "not_found"}
        except:
            return {"status": "error"}

    def check_ssl_details(self, hostname):
        self.reporter.print_status(f"در حال بررسی گواهینامه SSL/TLS برای {hostname}...", "info")
        results = {}
        try:
            context = ssl.create_default_context()
            with socket.create_connection((hostname, 443), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert_bin = ssock.getpeercert(True)
                    cert = x509.load_der_x509_certificate(cert_bin, default_backend())

                    results['subject'] = str(cert.subject)
                    results['issuer'] = str(cert.issuer)
                    results['version'] = ssock.version()
                    results['expiry'] = cert.not_valid_after_utc.isoformat()

                    if ssock.version() in ['TLSv1', 'TLSv1.1', 'SSLv2', 'SSLv3']:
                        self.reporter.print_status(f"پروتکل ناامن: {ssock.version()}", "error")
                        results['insecure_protocol'] = True
                    else:
                        results['insecure_protocol'] = False

                    self.reporter.print_status(f"تاریخ انقضای گواهینامه: {results['expiry']}", "success")
        except Exception as e:
            self.reporter.print_status(f"خطا در بررسی SSL: {str(e)}", "error")
            results['error'] = str(e)

        return results

    async def run(self, url, custom_wordlist=None):
        hostname = url.split('//')[-1].split('/')[0]
        async with aiohttp.ClientSession() as session:
            # Run robots check and path check concurrently
            robots_task = self.check_robots_txt(session, url)
            headers_task = self.check_security_headers(session, url)
            paths_task = self.check_sensitive_paths(session, url, custom_wordlist)

            robots, headers, paths = await asyncio.gather(robots_task, headers_task, paths_task)

            return {
                "security_headers": headers,
                "sensitive_paths": paths,
                "robots_txt": robots,
                "ssl_details": self.check_ssl_details(hostname) if url.startswith('https') else "N/A"
            }
