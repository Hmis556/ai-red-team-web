"""
CDN 检测与真实源 IP 探测模块
基于 CNAME、IP 段、HTTP 响应头识别 CDN 服务商
支持 Cloudflare / Akamai / AWS CloudFront / 阿里云 / 腾讯云 / Azure / GCP
"""
import asyncio
import ipaddress
import re
from typing import Dict, List, Optional, Set, Tuple

import aiohttp

# CDN CNAME 特征库
CDN_CNAME_PATTERNS = {
    "Cloudflare": [r"\.cloudflare\.com$", r"\.cloudflare\.net$"],
    "Akamai": [r"\.akamai\.net$", r"\.akamaiedge\.net$", r"\.akamaitechnologies\.com$"],
    "AWS CloudFront": [r"\.cloudfront\.net$"],
    "Azure CDN": [r"\.azureedge\.net$", r"\.azurefd\.net$", r"\.trafficmanager\.net$"],
    "Azure App Service": [r"\.azurewebsites\.net$"],
    "Google Cloud CDN": [r"\.cdn\.goog$", r"\.googleusercontent\.com$"],
    "Google App Engine": [r"\.appspot\.com$"],
    "阿里云 CDN": [r"\.aliyuncs\.com$", r"\.alikunlun\.com$"],
    "腾讯云 CDN": [r"\.cdn\.dnsv1\.com$", r"\.qlivecdn\.com$", r"\.dnsv1\.com$"],
    "华为云 CDN": [r"\.hwcdn\.net$", r"\.cdn\.hwccpc\.com$"],
    "又拍云": [r"\.b0\.upaiyun\.com$", r"\.upaiyun\.com$"],
    "七牛云": [r"\.qiniucdn\.com$", r"\.qiniudns\.com$"],
    "Fastly": [r"\.fastly\.net$", r"\.fastlylb\.net$"],
    "Vercel": [r"\.vercel\.app$", r"\.now\.sh$"],
    "Netlify": [r"\.netlify\.app$"],
    "StackPath": [r"\.stackpathcdn\.com$"],
    "CacheFly": [r"\.cachefly\.net$"],
}

# CDN IP 段（常见段，不完全覆盖）
CDN_IP_RANGES = {
    "Cloudflare": [
        "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
        "104.16.0.0/13", "104.24.0.0/14", "108.162.192.0/18",
        "131.0.72.0/22", "141.101.64.0/18", "162.158.0.0/15",
        "172.64.0.0/13", "173.245.48.0/20", "188.114.96.0/20",
        "190.93.240.0/20", "197.234.240.0/22", "198.41.128.0/17",
    ],
    "Akamai": [
        "104.64.0.0/10", "184.24.0.0/13", "184.50.0.0/14",
        "2.16.0.0/13", "23.0.0.0/12", "23.192.0.0/11",
        "23.32.0.0/11", "23.64.0.0/14", "23.72.0.0/13",
        "23.80.0.0/12", "63.208.0.0/12", "65.192.0.0/11",
        "69.192.0.0/16", "69.194.0.0/15", "72.246.0.0/15",
    ],
    "AWS CloudFront": [
        "13.32.0.0/15", "13.224.0.0/14", "52.46.0.0/18",
        "52.84.0.0/15", "54.182.0.0/16", "54.192.0.0/16",
        "54.230.0.0/16", "54.239.128.0/18", "54.240.128.0/18",
        "99.84.0.0/16", "143.204.0.0/16", "205.251.192.0/19",
    ],
    "阿里云 CDN": [
        "47.97.0.0/16", "47.98.0.0/16", "118.31.0.0/16",
        "119.147.0.0/16", "120.40.0.0/16", "140.205.0.0/16",
    ],
}

# CDN HTTP 响应头特征
CDN_HEADER_PATTERNS = {
    "Cloudflare": ["cf-ray", "__cfduid", "cloudflare"],
    "Akamai": ["x-akamai-", "akamai"],
    "AWS CloudFront": ["x-amz-cf-id", "x-amz-cf-pop", "cloudfront"],
    "Fastly": ["x-fastly-", "x-served-by"],
    "Varnish": ["x-varnish", "via.*varnish"],
    "阿里云": ["x-cdn", "aliyun"],
    "腾讯云": ["tencent", "txwaf"],
}


def detect_cdn_by_cname(cname: str) -> Optional[str]:
    """根据 CNAME 记录识别 CDN 服务商"""
    for provider, patterns in CDN_CNAME_PATTERNS.items():
        for pattern in patterns:
            if re.search(pattern, cname, re.IGNORECASE):
                return provider
    return None


def detect_cdn_by_ip(ip_str: str) -> Optional[str]:
    """根据 IP 段识别 CDN"""
    try:
        ip = ipaddress.ip_address(ip_str)
        for provider, ranges in CDN_IP_RANGES.items():
            for cidr in ranges:
                if ip in ipaddress.ip_network(cidr):
                    return provider
    except ValueError:
        pass
    return None


def detect_cdn_by_headers(headers: dict) -> Optional[str]:
    """根据 HTTP 响应头识别 CDN"""
    headers_lower = {k.lower(): v.lower() for k, v in headers.items()}
    for provider, patterns in CDN_HEADER_PATTERNS.items():
        for pattern in patterns:
            for hk, hv in headers_lower.items():
                if pattern in hk or pattern in hv:
                    return provider
    return None


class CDNDetector:
    """CDN 综合检测引擎"""

    @staticmethod
    def detect(fqdn: str, ip: Optional[str] = None,
               cname: Optional[str] = None,
               headers: Optional[dict] = None) -> Dict:
        """多维度 CDN 检测"""
        result = {
            "is_cdn": False,
            "provider": None,
            "evidence": [],
        }

        if cname:
            provider = detect_cdn_by_cname(cname)
            if provider:
                result["is_cdn"] = True
                result["provider"] = provider
                result["evidence"].append(f"CNAME匹配: {cname}")
                return result

        if ip:
            provider = detect_cdn_by_ip(ip)
            if provider:
                result["is_cdn"] = True
                result["provider"] = provider
                result["evidence"].append(f"IP段匹配: {ip}")
                return result

        if headers:
            provider = detect_cdn_by_headers(headers)
            if provider:
                result["is_cdn"] = True
                result["provider"] = provider
                result["evidence"].append(f"响应头匹配")
                return result

        return result

    @staticmethod
    async def probe_real_ip(fqdn: str, session: aiohttp.ClientSession) -> List[str]:
        """真实源 IP 探测：多种方法"""
        candidates = set()

        # 1. DNS 历史记录 (crt.sh 的 IP)
        try:
            async with session.get(
                f"https://crt.sh/?q=%25.{fqdn.split('.', 1)[1] if '.' in fqdn else fqdn}&output=json",
                timeout=15
            ) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    for entry in data:
                        name = entry.get("name_value", "")
                        if fqdn in name:
                            ip_str = entry.get("ip", "")
                            if ip_str and not detect_cdn_by_ip(ip_str):
                                candidates.add(ip_str)
        except Exception:
            pass

        # 2. SecurityTrails DNS history (免费)
        try:
            domain = ".".join(fqdn.split(".")[-2:])
            async with session.get(
                f"https://api.securitytrails.com/v1/domain/{domain}/subdomains",
                headers={"APIKEY": ""},
                timeout=10
            ) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    # SecurityTrails returns subdomains, we'd need to resolve
                    pass
        except Exception:
            pass

        # 3. 子域名遍历法：常见 CDN 的回源 IP
        # 对常见非 CDN 子域名进行解析
        non_cdn_subs = ["direct", "origin", "source", "backup", "internal",
                        "mx", "mail", "smtp", "pop3", "imap"]
        try:
            import dns.asyncresolver
            for sub in non_cdn_subs:
                try:
                    test_fqdn = f"{sub}.{fqdn.split('.', 1)[1] if '.' in fqdn else fqdn}"
                    answers = await dns.asyncresolver.resolve(test_fqdn, "A", lifetime=2)
                    for ans in answers:
                        ip_str = str(ans)
                        if not detect_cdn_by_ip(ip_str):
                            candidates.add(ip_str)
                except Exception:
                    pass
        except ImportError:
            pass

        return list(candidates)[:10]
