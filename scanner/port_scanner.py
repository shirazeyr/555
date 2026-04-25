import socket
import asyncio
import nmap
import random
from concurrent.futures import ThreadPoolExecutor
from tqdm import tqdm

class PortScanner:
    def __init__(self, reporter):
        self.reporter = reporter
        self.common_ports = [21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 1433, 1521, 3306, 3389, 5432, 8080, 8443]
        self.semaphore = asyncio.Semaphore(50) # Limit concurrent tasks

    async def scan_port(self, host, port, pbar):
        async with self.semaphore:
            try:
                # Adaptive delay with jitter (updated to 0.3s - 0.8s as per agreement)
                await asyncio.sleep(random.uniform(0.3, 0.8))

                # Use asyncio to perform a non-blocking connection check
                conn = asyncio.open_connection(host, port)
                reader, writer = await asyncio.wait_for(conn, timeout=1.5)
                writer.close()
                await writer.wait_closed()
                pbar.update(1)
                return port, True
            except:
                pbar.update(1)
                return port, False

    async def fast_scan(self, host):
        self.reporter.print_status(f"Starting fast port scan on {host}...", "info")

        pbar = tqdm(total=len(self.common_ports), desc="Scanning Ports", unit="port", leave=False)
        tasks = [self.scan_port(host, port, pbar) for port in self.common_ports]
        results = await asyncio.gather(*tasks)
        pbar.close()

        open_ports = [port for port, is_open in results if is_open]

        for port in open_ports:
            self.reporter.print_status(f"Port {port} is OPEN", "warning")

        return open_ports

    def nmap_scan(self, host):
        self.reporter.print_status(f"Starting deep Nmap scan on {host}...", "info")
        try:
            nm = nmap.PortScanner()
            # -sV: Service version detection, -T4: Faster execution
            nm.scan(host, arguments='-sV -T4')

            scan_results = []
            if host in nm.all_hosts():
                for proto in nm[host].all_protocols():
                    lport = nm[host][proto].keys()
                    for port in lport:
                        state = nm[host][proto][port]['state']
                        service = nm[host][proto][port]['name']
                        version = nm[host][proto][port]['version']
                        product = nm[host][proto][port]['product']

                        result = {
                            "port": port,
                            "state": state,
                            "service": service,
                            "product": product,
                            "version": version
                        }
                        scan_results.append(result)
                        self.reporter.print_status(f"Nmap found {port}/{proto}: {state} | {service} {product} {version}", "warning")
            return scan_results
        except Exception as e:
            self.reporter.print_status(f"Nmap scan failed: {str(e)}", "error")
            return []

    async def run(self, host, deep_scan=False):
        results = {
            "fast_scan": await self.fast_scan(host),
            "deep_scan": []
        }

        if deep_scan:
            # Run nmap_scan in a separate thread to avoid blocking asyncio loop
            loop = asyncio.get_event_loop()
            with ThreadPoolExecutor() as pool:
                results["deep_scan"] = await loop.run_in_executor(pool, self.nmap_scan, host)

        return results
