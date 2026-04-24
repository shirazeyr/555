import aiohttp
import asyncio
import random
from bs4 import BeautifulSoup

class BruteForceSimulator:
    def __init__(self, reporter):
        self.reporter = reporter
        self.common_creds = [
            ('admin', 'admin'),
            ('admin', '123456'),
            ('admin', 'password'),
            ('admin', 'admin123'),
            ('root', 'root'),
            ('root', '123456'),
            ('user', 'user'),
            ('test', 'test'),
            ('admin', 'admin@123'),
            ('admin', 'welcome'),
            ('admin', 'qwerty'),
            ('admin', '12345'),
            ('manager', 'manager'),
            ('support', 'support'),
            ('dev', 'dev'),
            ('guest', 'guest'),
            ('webmaster', 'webmaster'),
            ('sysadmin', 'sysadmin'),
            ('administrator', 'administrator'),
            ('administrator', 'password123')
        ]
        self.login_paths = [
            '/admin', '/admin/', '/login', '/wp-login.php', '/administrator',
            '/cp', '/controlpanel', '/signin', '/auth/login', '/user/login'
        ]

    async def is_login_portal(self, session, url):
        try:
            async with session.get(url, timeout=5) as response:
                if response.status == 200:
                    html = await response.text()
                    soup = BeautifulSoup(html, 'html.parser')
                    # Check for password inputs
                    if soup.find('input', {'type': 'password'}):
                        return True
                    # Check for common login keywords in form actions or text
                    forms = soup.find_all('form')
                    for form in forms:
                        action = form.get('action', '').lower()
                        if 'login' in action or 'auth' in action or 'signin' in action:
                            return True
        except:
            pass
        return False

    async def attempt_login(self, session, url, username, password):
        # This is a generic low-noise attempt. Real brute force would need to find
        # the exact field names (e.g., 'username', 'user', 'email').
        # We'll try common field name variations.

        field_variants = [
            {'user': username, 'pass': password},
            {'username': username, 'password': password},
            {'login': username, 'password': password},
            {'email': username, 'password': password}
        ]

        # Random sleep to bypass simple WAFs
        await asyncio.sleep(random.uniform(1.0, 3.0))

        for fields in field_variants:
            try:
                async with session.post(url, data=fields, timeout=5) as response:
                    # Very basic success check: redirect or change in content
                    # Real-world is much more complex (cookies, tokens, etc.)
                    if response.status in [302, 301] or "dashboard" in (await response.text()).lower():
                        return True
            except:
                pass
        return False

    async def run(self, base_url):
        self.reporter.print_status(f"در حال بررسی پورتال‌های لاگین در {base_url}...", "info")
        found_portals = []

        async with aiohttp.ClientSession() as session:
            # 1. Discover portals
            for path in self.login_paths:
                target_url = f"{base_url.rstrip('/')}{path}"
                if await self.is_login_portal(session, target_url):
                    self.reporter.print_status(f"پورتال لاگین احتمالی یافت شد: {target_url}", "warning")
                    found_portals.append(target_url)

            # 2. Simulate brute-force on found portals
            results = []
            for portal in found_portals:
                self.reporter.print_status(f"شبیه‌سازی ورود (Brute-force) روی: {portal}", "info")
                for user, pw in self.common_creds:
                    success = await self.attempt_login(session, portal, user, pw)
                    if success:
                        self.reporter.print_status(f"احتمال ورود موفقیت‌آمیز با [{user}:{pw}] در {portal}", "error")
                        results.append({"portal": portal, "credentials": f"{user}:{pw}", "status": "VULNERABLE"})
                        break # Stop after first success for low noise

            return results
