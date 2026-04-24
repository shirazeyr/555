import aiohttp
import re
import asyncio
from bs4 import BeautifulSoup
from urllib.parse import urljoin

class APIAnalyzer:
    def __init__(self, reporter):
        self.reporter = reporter
        self.api_patterns = [
            r'/api/v[0-9]+',
            r'/v[0-9]+/api',
            r'/graphql',
            r'/swagger',
            r'/endpoints'
        ]

    async def check_rate_limiting(self, url):
        self.reporter.print_status(f"تست محدودیت درخواست (Rate Limiting) برای {url}...", "info")
        async with aiohttp.ClientSession() as session:
            tasks = []
            for _ in range(20):
                tasks.append(session.get(url, timeout=10))

            responses = await asyncio.gather(*tasks, return_exceptions=True)

            status_codes = []
            for resp in responses:
                if isinstance(resp, aiohttp.ClientResponse):
                    status_codes.append(resp.status)
                else:
                    status_codes.append("ERROR")

            if 429 in status_codes:
                self.reporter.print_status("محدودیت درخواست فعال است (کد ۴۲۹ شناسایی شد)", "success")
                return {"vulnerable": False, "details": "429 status code detected"}
            else:
                self.reporter.print_status("محدودیت درخواست احتمالاً غیرفعال است (عدم شناسایی کد ۴۲۹)", "warning")
                return {"vulnerable": True, "details": "No 429 status code detected during benchmark"}

    async def fetch_js_and_scan(self, session, js_url, endpoints):
        try:
            async with session.get(js_url, timeout=5) as js_resp:
                js_content = await js_resp.text()
                for pattern in self.api_patterns:
                    for match in re.findall(pattern, js_content):
                        endpoints.add(match)
        except:
            pass

    async def discover_endpoints(self, url):
        self.reporter.print_status(f"در حال جستجوی Endpointهای API برای {url}...", "info")
        endpoints = set()
        async with aiohttp.ClientSession() as session:
            try:
                # 1. Check homepage source
                async with session.get(url, timeout=10) as response:
                    html = await response.text()
                    soup = BeautifulSoup(html, 'html.parser')

                    # Look for links and scripts
                    scripts = [script.get('src') for script in soup.find_all('script', src=True)]

                    # Scan for patterns in HTML
                    for pattern in self.api_patterns:
                        for match in re.findall(pattern, html):
                            endpoints.add(match)

                    # 2. Check linked JS files concurrently
                    js_tasks = []
                    for script_src in scripts:
                        js_url = urljoin(url, script_src)
                        js_tasks.append(self.fetch_js_and_scan(session, js_url, endpoints))

                    if js_tasks:
                        await asyncio.gather(*js_tasks)

            except Exception as e:
                self.reporter.print_status(f"خطا در کشف Endpointها: {str(e)}", "error")

        for ep in endpoints:
            self.reporter.print_status(f"نقطه انتهایی API احتمالی یافت شد: {ep}", "warning")

        return list(endpoints)

    async def run(self, url):
        # Run rate limiting and discovery concurrently
        rate_task = self.check_rate_limiting(url)
        discovery_task = self.discover_endpoints(url)

        rate_result, discovery_result = await asyncio.gather(rate_task, discovery_task)

        return {
            "rate_limiting": rate_result,
            "discovered_endpoints": discovery_result
        }
