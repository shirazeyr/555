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
        self.default_sensitive_paths = [
            '/.env', '/.git/', '/config.php', '/wp-config.php', '/admin/',
            '/wp-admin/', '/.htaccess', '/.git/config', '/api/v1/', '/swagger.json',
            '/robots.txt', '/.env.example', '/docker-compose.yml', '/phpinfo.php',
            '/.old', '/.bak', '/config.php~', '/backup.zip', '/site.rar'
        ]
        self.fuzz_list = self.default_sensitive_paths + [
            '/.git/index', '/.git/HEAD', '/.gitignore', '/.ssh/id_rsa', '/.aws/credentials',
            '/config/database.yml', '/config/settings.py', '/web.config', '/php.ini',
            '/error_log', '/access_log', '/wp-content/debug.log', '/yarn.lock', '/package-lock.json',
            '/.env.local', '/.env.dev', '/.env.prod', '/.dockerignore', '/Dockerfile',
            '/README.md', '/LICENSE', '/CONTRIBUTING.md', '/CHANGELOG.md',
            '/api/v2/', '/api/v3/', '/v1/api', '/graphql', '/graphiql', '/playground',
            '/server-status', '/server-info', '/phpmyadmin/', '/pma/', '/myadmin/',
            '/elmah.axd', '/trace.axd', '/.DS_Store', '/Thumbs.db',
            '/backup.sql', '/db.sql', '/dump.sql', '/data.zip', '/temp.zip',
            '/.svn/', '/.hg/', '/CVS/', '/.bzr/',
            '/api-docs', '/swagger-ui.html', '/v2/api-docs', '/swagger-resources',
            '/id_rsa', '/id_dsa', '/id_ecdsa', '/id_ed25519',
            '/.bash_history', '/.zsh_history', '/.mysql_history',
            '/etc/passwd', '/etc/shadow', '/etc/group',
            '/proc/self/environ', '/.ssh/known_hosts', '/.ssh/authorized_keys',
            '/wp-config.php.bak', '/wp-config.php.old', '/wp-config.php.save',
            '/index.php.bak', '/index.php.old', '/index.php~',
            '/scripts/setup.php', '/install.php', '/upgrade.php',
            '/test.php', '/info.php', '/temp.php', '/shell.php'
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

    async def check_sensitive_paths(self, session, url, custom_wordlist=None, use_fuzz=False):
        self.reporter.print_status(f"در حال بررسی مسیرهای حساس برای {url}...", "info")

        if custom_wordlist:
            try:
                with open(custom_wordlist, 'r') as f:
                    paths = [line.strip() for line in f if line.strip()]
            except Exception as e:
                self.reporter.print_status(f"خطا در خواندن Wordlist: {str(e)}", "error")
                paths = self.fuzz_list if use_fuzz else self.default_sensitive_paths
        else:
            paths = self.fuzz_list if use_fuzz else self.default_sensitive_paths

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

    async def run(self, url, custom_wordlist=None, use_fuzz=False):
        hostname = url.split('//')[-1].split('/')[0]
        async with aiohttp.ClientSession() as session:
            # Run robots check and path check concurrently
            robots_task = self.check_robots_txt(session, url)
            headers_task = self.check_security_headers(session, url)
            paths_task = self.check_sensitive_paths(session, url, custom_wordlist, use_fuzz)

            robots, headers, paths = await asyncio.gather(robots_task, headers_task, paths_task)

            return {
                "security_headers": headers,
                "sensitive_paths": paths,
                "robots_txt": robots,
                "ssl_details": self.check_ssl_details(hostname) if url.startswith('https') else "N/A"
            }
