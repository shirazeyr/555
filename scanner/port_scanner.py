import socket
import asyncio
import nmap
import os
import sys
from concurrent.futures import ThreadPoolExecutor

class PortScanner:
    def __init__(self, reporter):
        self.reporter = reporter
        self.common_ports = [21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 1433, 1521, 3306, 3389, 5432, 8080, 8443]
        self.nmap_paths = [
            'nmap', # Default in PATH
            'C:\\Program Files (x86)\\Nmap\\nmap.exe',
            'C:\\Program Files\\Nmap\\nmap.exe',
            '/usr/bin/nmap',
            '/usr/local/bin/nmap',
            '/opt/local/bin/nmap'
        ]

    async def scan_port(self, host, port):
        try:
            # Use asyncio to perform a non-blocking connection check
            conn = asyncio.open_connection(host, port)
            reader, writer = await asyncio.wait_for(conn, timeout=1.0)
            writer.close()
            await writer.wait_closed()
            return port, True
        except:
            return port, False

    async def fast_scan(self, host):
        self.reporter.print_status(f"Starting fast port scan on {host}...", "info")
        tasks = [self.scan_port(host, port) for port in self.common_ports]
        results = await asyncio.gather(*tasks)
        open_ports = [port for port, is_open in results if is_open]

        for port in open_ports:
            self.reporter.print_status(f"Port {port} is OPEN", "warning")

        return open_ports

    def _get_nmap_instance(self):
        for path in self.nmap_paths:
            try:
                # If path is 'nmap', it just uses whatever is in PATH.
                # If it's a full path, we check if it exists before trying.
                if os.path.isabs(path) and not os.path.exists(path):
                    continue

                nm = nmap.PortScanner(nmap_search_path=(path,))
                return nm
            except:
                continue

        # Last resort: try default initialization
        return nmap.PortScanner()

    def nmap_scan(self, host):
        self.reporter.print_status(f"Starting deep Nmap scan on {host}...", "info")
        try:
            nm = self._get_nmap_instance()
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
