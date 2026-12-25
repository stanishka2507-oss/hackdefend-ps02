import hashlib
import re
from androguard.core.apk import APK

DANGEROUS_PERMISSIONS = {
    "android.permission.READ_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.SEND_SMS",
    "android.permission.READ_CALL_LOG",
    "android.permission.RECORD_AUDIO",
    "android.permission.CAMERA",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.READ_CONTACTS",
    "android.permission.INSTALL_PACKAGES",
}

def get_file_hashes(file_path):
    md5 = hashlib.md5()
    sha256 = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            md5.update(chunk)
            sha256.update(chunk)
    return {"md5": md5.hexdigest(), "sha256": sha256.hexdigest()}

def extract_urls_and_ips(apk):
    urls = set()
    ips = set()
    url_pattern = re.compile(r"https?://[a-zA-Z0-9.-]+(?:/[^\s\"'<>]*)?")
    ip_pattern = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

    for dex in apk.get_all_dex():
        text = dex.decode("utf-8", errors="ignore")
        for u in url_pattern.findall(text):
            urls.add(u)
        for ip in ip_pattern.findall(text):
            ips.add(ip)

    return sorted(urls)[:25], sorted(ips)[:25]

def analyze_apk(apk_path):
    apk = APK(apk_path)
    permissions = apk.get_permissions()
    dangerous = [p for p in permissions if p in DANGEROUS_PERMISSIONS]
    urls, ips = extract_urls_and_ips(apk)

    # Simple Risk Score (0-100)
    score = min(100, len(dangerous) * 15 + len(ips) * 10 + (10 if len(urls) > 5 else 0))

    return {
        "app_name": apk.get_app_name(),
        "package_name": apk.get_package(),
        "version": apk.get_androidversion_name(),
        "hashes": get_file_hashes(apk_path),
        "total_permissions": len(permissions),
        "dangerous_permissions": dangerous,
        "extracted_urls": urls,
        "extracted_ips": ips,
        "risk_score": score,
    }

if __name__ == "__main__":
    import sys, json
    if len(sys.argv) < 2:
        print("Usage: python apk_analyzer.py <path_to_apk>")
    else:
        report = analyze_apk(sys.argv[1])
        print(json.dumps(report, indent=2))