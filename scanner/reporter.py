import json
import os
import re
from datetime import datetime
from colorama import Fore, Style, init

# Initialize colorama
init(autoreset=True)

class Reporter:
    def __init__(self, output_dir="reports"):
        self.output_dir = output_dir
        if not os.path.exists(self.output_dir):
            os.makedirs(self.output_dir)

    def print_status(self, message, status="info"):
        if status == "info":
            print(f"{Fore.BLUE}[*] {message}")
        elif status == "success":
            print(f"{Fore.GREEN}[+] {message}")
        elif status == "warning":
            print(f"{Fore.YELLOW}[!] {message}")
        elif status == "error":
            print(f"{Fore.RED}[-] {message}")
        elif status == "header":
            print(f"\n{Style.BRIGHT}{Fore.CYAN}{'='*50}\n{message}\n{'='*50}")

    def _sanitize_filename(self, target):
        # Remove protocol and replace non-alphanumeric chars with underscore
        clean = re.sub(r'https?://', '', target)
        clean = re.sub(r'[^a-zA-Z0-9]', '_', clean)
        return clean[:50] # Limit length

    def generate_json_report(self, target, results):
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        safe_target = self._sanitize_filename(target)
        filename = f"report_{safe_target}_{timestamp}.json"
        filepath = os.path.join(self.output_dir, filename)

        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(results, f, indent=4, ensure_ascii=False)

        self.print_status(f"گزارش JSON ذخیره شد: {filepath}", "success")
        return filepath

    def generate_markdown_report(self, target, results):
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        safe_target = self._sanitize_filename(target)
        filename = f"report_{safe_target}_{timestamp}.md"
        filepath = os.path.join(self.output_dir, filename)

        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(f"# گزارش اسکن امنیتی برای {target}\n")
            f.write(f"تاریخ اسکن: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")

            for section, data in results.items():
                # Special handling for GraphQL Schema to avoid cluttering MD
                if section == "graphql_analysis" and isinstance(data, dict):
                    f.write(f"## تحلیل GraphQL\n")
                    f.write(f"- **Introspection فعال است**: {data.get('introspection_enabled')}\n")
                    f.write(f"### فیلدها و موجودیت‌های حساس یافت شده:\n")
                    for item in data.get('sensitive_elements', []):
                        f.write(f"- [{item['type']}] **{item['field']}**: {item.get('description')}\n")
                    f.write(f"\n*نکته: Schema کامل در فایل JSON ذخیره شده است.*\n\n")
                    continue

                f.write(f"## {section}\n")
                if isinstance(data, list):
                    for item in data:
                        if isinstance(item, dict):
                            for k, v in item.items():
                                f.write(f"- **{k}**: {v}\n")
                            f.write("\n")
                        else:
                            f.write(f"- {item}\n")
                elif isinstance(data, dict):
                    for k, v in data.items():
                        if isinstance(v, dict):
                             f.write(f"### {k}\n")
                             for sub_k, sub_v in v.items():
                                 f.write(f"- **{sub_k}**: {sub_v}\n")
                        else:
                            f.write(f"- **{k}**: {v}\n")
                else:
                    f.write(f"{data}\n")
                f.write("\n")

            f.write("## تحلیل و اصلاح (Remediation)\n")
            f.write("۱. **هدرهای امنیتی**: هدرهای مفقود را در تنظیمات وب‌سرور اضافه کنید.\n")
            f.write("۲. **مسیرهای حساس**: دسترسی به فایل‌های تنظیمات و پوشه‌های مدیریتی را محدود کنید.\n")
            f.write("۳. **API**: محدودیت درخواست (Rate Limiting) را فعال کنید.\n")
            f.write("۴. **GraphQL**: در محیط Production قابلیت Introspection را غیرفعال کنید.\n")
            f.write("۵. **احراز هویت**: از رمزهای عبور قوی و احراز هویت دو مرحله‌ای (2FA) استفاده کنید.\n")

        self.print_status(f"گزارش Markdown ذخیره شد: {filepath}", "success")
        return filepath

    def print_summary(self, results):
        self.print_status("خلاصه نتایج اسکن", "header")
        for section, data in results.items():
            if section in ["target", "timestamp"]:
                self.print_status(f"{section}: {data}", "info")
                continue

            if isinstance(data, (list, dict)):
                count = len(data)
                self.print_status(f"{section}: {count} مورد یافته شد", "info")
            else:
                self.print_status(f"{section}: {data}", "info")
