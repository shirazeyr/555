import aiohttp
import ssl
import socket
import asyncio
import random
from datetime import datetime
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from tqdm import tqdm

class VulnChecker:
    def __init__(self, reporter):
        self.reporter = reporter
        self.sensitive_paths = [
            '/.env', '/.git/', '/config.php', '/wp-config.php', '/admin/',
            '/wp-admin/', '/.htaccess', '/.git/config', '/api/v1/', '/swagger.json',
            '/robots.txt', '/docker-compose.yml'
        ]
        self.signatures = {
            '.env': ['='],
            '.git/': ['[core]'],
            '.sql': ['CREATE TABLE', 'INSERT INTO'],
            'wp-config.php': ['DB_NAME', 'DB_PASSWORD'],
            'docker-compose.yml': ['services:', 'version:']
        }
        self.strict_extensions = {
            '.env': 'application/octet-stream',
            '.sql': 'text/plain',
            '.git': 'application/octet-stream',
            '.json': 'application/json',
            '.xml': 'application/xml',
            '.log': 'text/plain',
            '.bak': 'application/octet-stream',
            '.zip': 'application/zip',
            '.rar': 'application/x-rar-compressed',
            '.htaccess': 'text/plain',
            '.php': 'text/plain'
        }
        self.semaphore = asyncio.Semaphore(10) # Added semaphore for better rate control

    async def check_security_headers(self, session, url):
        self.reporter.print_status(f"در حال بررسی هدرهای امنیتی برای {url}...", "info")
        results = {}
        try:
            async with session.get(url, timeout=10, allow_redirects=False) as response:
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
                    else:
                        results[header] = "MISSING"
        except Exception as e:
            self.reporter.print_status(f"خطا در بررسی هدرها: {str(e)}", "error")
        return results

    def _validate_content(self, path, content):
        path_lower = path.lower()
        for key, sigs in self.signatures.items():
            if key.lower() in path_lower:
                if not any(sig in content for sig in sigs):
                    return False
        return True

    def _validate_content_type(self, path, content_type):
        if not content_type:
            return True
        content_type = content_type.lower()
        path_lower = path.lower()
        for ext in self.strict_extensions:
            if ext.lower() in path_lower:
                if 'text/html' in content_type:
                    return False
        return True

    async def check_single_path(self, session, target_url, pbar):
        async with self.semaphore:
            try:
                # Adaptive delay with jitter
                await asyncio.sleep(random.uniform(0.3, 0.8))

                async with session.get(target_url, timeout=5, allow_redirects=False) as response:
                    if response.status == 200:
                        content_type = response.headers.get('Content-Type', '')

                        if not self._validate_content_type(target_url, content_type):
                            return None

                        # We use read() to be safe with binary files, but text() for signature matching
                        try:
                            content = await response.text()
                        except UnicodeDecodeError:
                            # If it's binary, it won't match our text signatures anyway
                            # unless we just want to know it exists.
                            # But user asked for signature matching.
                            return None

                        if not self._validate_content(target_url, content):
                            return None

                        self.reporter.print_status(f"مسیر حساس تایید شده پیدا شد: {target_url}", "success")
                        return {"url": target_url, "status": 200}
            except:
                pass
            finally:
                if pbar:
                    pbar.update(1)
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
        pbar = tqdm(total=len(paths), desc="Scanning Paths", unit="path", leave=False)
        for path in paths:
            target_url = f"{url.rstrip('/')}{path if path.startswith('/') else '/' + path}"
            tasks.append(self.check_single_path(session, target_url, pbar))

        results = await asyncio.gather(*tasks)
        pbar.close()
        return [r for r in results if r]

    async def check_robots_txt(self, session, url):
        target_url = f"{url.rstrip('/')}/robots.txt"
        try:
            async with session.get(target_url, timeout=5, allow_redirects=False) as response:
                if response.status == 200:
                    text = await response.text()
                    disallowed = [line for line in text.split('\n') if line.startswith('Disallow:')]
                    if disallowed:
                        return {"status": "found", "disallowed_count": len(disallowed), "content": text}
                    return {"status": "found", "content": text}
                else:
                    return {"status": "not_found"}
        except:
            return {"status": "error"}

    def check_ssl_details(self, hostname):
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
                        results['insecure_protocol'] = True
                    else:
                        results['insecure_protocol'] = False
        except Exception as e:
            results['error'] = str(e)

        return results

    async def run(self, session, url, custom_wordlist=None):
        hostname = url.split('//')[-1].split('/')[0]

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
