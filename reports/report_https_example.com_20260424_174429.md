# گزارش اسکن امنیتی برای https://example.com
تاریخ اسکن: 2026-04-24 17:44:29

## target
https://example.com

## timestamp
479.634985768

## port_scan
- **fast_scan**: [80, 443, 8080, 8443]
- **deep_scan**: []

## vulnerabilities
- **security_headers**: {'Strict-Transport-Security': 'MISSING', 'Content-Security-Policy': 'MISSING', 'X-Frame-Options': 'MISSING', 'X-Content-Type-Options': 'MISSING', 'X-XSS-Protection': 'MISSING', 'Referrer-Policy': 'MISSING'}
- **sensitive_paths**: []
- **ssl_details**: {'subject': '<Name(CN=example.com)>', 'issuer': '<Name(C=US,O=CLOUDFLARE\\, INC.,CN=Cloudflare TLS Issuing ECC CA 1)>', 'version': 'TLSv1.3', 'expiry': '2026-07-01T21:24:46+00:00', 'insecure_protocol': False}

## api_analysis
- **rate_limiting**: {'vulnerable': True, 'details': 'No 429 status code detected during benchmark'}
- **discovered_endpoints**: []

## تحلیل و اصلاح (Remediation)
این بخش شامل توصیه‌های امنیتی بر اساس یافته‌ها است.
