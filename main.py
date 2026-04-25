import asyncio
import argparse
import sys
import os
import aiohttp
from scanner.reporter import Reporter
from scanner.port_scanner import PortScanner
from scanner.vuln_checker import VulnChecker
from scanner.api_analyzer import APIAnalyzer

async def detect_waf(session, url, reporter):
    try:
        async with session.get(url, timeout=10) as response:
            server = response.headers.get('Server', '')
            if 'cloudflare' in server.lower():
                msg = "ترافیک از طریق Cloudflare عبور می‌کند. برخی نتایج ممکن است توسط WAF محدود یا مخفی شده باشند."
                reporter.print_status(msg, "warning")
                return msg
    except:
        pass
    return None

async def scan_target(session, url, args, reporter):
    reporter.print_status(f"شروع اسکن حرفه‌ای برای هدف: {url}", "header")

    # WAF Detection
    waf_message = await detect_waf(session, url, reporter)

    # Extract hostname for port scanning
    hostname = url.split('//')[-1].split('/')[0]

    results = {
        "target": url,
        "timestamp": str(asyncio.get_event_loop().time()),
        "waf_detected": waf_message
    }

    # 1. Port Scan
    port_scanner = PortScanner(reporter)
    results["port_scan"] = await port_scanner.run(hostname, deep_scan=args.deep)

    # 2. Vulnerability Check & API Analysis concurrently
    vuln_checker = VulnChecker(reporter)
    api_analyzer = APIAnalyzer(reporter)

    vuln_task = vuln_checker.run(session, url, custom_wordlist=args.wordlist)
    api_task = api_analyzer.run(session, url)

    vuln_results, api_results = await asyncio.gather(vuln_task, api_task)

    results["vulnerabilities"] = vuln_results
    results["api_analysis"] = api_results

    # Generate Reports
    reporter.print_summary(results)
    reporter.generate_json_report(url, results)
    reporter.generate_markdown_report(url, results)

    return results

async def main():
    parser = argparse.ArgumentParser(description="Professional Web Security Scanner - اسکنر امنیت وب حرفه‌ای")
    parser.add_argument("-u", "--url", help="URL هدف برای اسکن (مثلا https://example.com)")
    parser.add_argument("-f", "--file", help="فایل متنی حاوی لیست URLها")
    parser.add_argument("-w", "--wordlist", help="مسیر فایل wordlist برای جستجوی مسیرهای حساس")
    parser.add_argument("--deep", action="store_true", help="فعال‌سازی اسکن عمیق Nmap")

    args = parser.parse_args()

    if not args.url and not args.file:
        parser.print_help()
        sys.exit(1)

    reporter = Reporter()
    targets = []

    if args.url:
        targets.append(args.url)

    if args.file:
        if os.path.exists(args.file):
            with open(args.file, 'r') as f:
                targets.extend([line.strip() for line in f if line.strip()])
        else:
            reporter.print_status(f"فایل یافت نشد: {args.file}", "error")
            sys.exit(1)

    # Single session for all targets
    async with aiohttp.ClientSession() as session:
        for target in targets:
            if not target.startswith(('http://', 'https://')):
                reporter.print_status(f"URL نامعتبر (پروتکل ذکر نشده): {target}", "warning")
                continue

            try:
                await scan_target(session, target, args, reporter)
            except Exception as e:
                reporter.print_status(f"خطا در اسکن {target}: {str(e)}", "error")

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\n[!] عملیات توسط کاربر متوقف شد.")
        sys.exit(0)
