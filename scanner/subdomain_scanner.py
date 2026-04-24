import aiohttp
import asyncio
import socket

class SubdomainScanner:
    def __init__(self, reporter):
        self.reporter = reporter
        self.common_subdomains = [
            'www', 'dev', 'api', 'stg', 'test', 'stage', 'staging', 'mail',
            'blog', 'vpn', 'admin', 'portal', 'webmail', 'remote', 'secure',
            'cdn', 'assets', 'static', 'm', 'shop', 'store', 'app', 'docs',
            'beta', 'alpha', 'dev-api', 'stg-api', 'internal', 'extranet',
            'intranet', 'hr', 'support', 'help'
        ]

    async def check_subdomain(self, subdomain, domain):
        target = f"{subdomain}.{domain}"
        try:
            # Use asyncio.get_event_loop().getaddrinfo for async DNS resolution
            loop = asyncio.get_event_loop()
            await loop.getaddrinfo(target, None)
            self.reporter.print_status(f"زیردامنه یافت شد: {target}", "success")
            return target
        except:
            return None

    async def run(self, domain):
        self.reporter.print_status(f"در حال جستجوی زیردامنه‌ها برای {domain}...", "info")

        # Strip protocol if present
        if '//' in domain:
            domain = domain.split('//')[-1].split('/')[0]

        tasks = [self.check_subdomain(sub, domain) for sub in self.common_subdomains]
        results = await asyncio.gather(*tasks)

        found = [r for r in results if r]
        return found
