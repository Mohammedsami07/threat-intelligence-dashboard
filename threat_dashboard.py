# ================================================
# Threat Intelligence Dashboard
# By: Mohammed Sami Amanullah
# MSc Cybersecurity Risk Management, Univ of Galway
# ================================================

import requests
import json
import datetime
import pandas as pd
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
from colorama import Fore, Style, init
init(autoreset=True)

# ⚠️ PASTE YOUR ABUSEIPDB API KEY HERE
API_KEY = "be92efeae4f27cc277473a2fa0bc98a4b643100ff9166579c5cb482d4f8c6b641a8526ea47241089"

def print_banner():
    print(Fore.CYAN + "=" * 55)
    print(Fore.CYAN + "   🔐 THREAT INTELLIGENCE DASHBOARD")
    print(Fore.CYAN + "   By Mohammed Sami Amanullah")
    print(Fore.CYAN + "   MSc Cybersecurity Risk Management")
    print(Fore.CYAN + "=" * 55)
    print()

def check_ip(ip):
    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {
        "Key": API_KEY,
        "Accept": "application/json"
    }
    params = {
        "ipAddress": ip,
        "maxAgeInDays": 90,
        "verbose": True
    }
    try:
        response = requests.get(url, headers=headers, params=params)
        return response.json()
    except Exception as e:
        print(Fore.RED + f"Error checking IP: {e}")
        return None

def get_risk_level(score):
    if score == 0:
        return "CLEAN", Fore.GREEN
    elif score < 25:
        return "LOW RISK", Fore.YELLOW
    elif score < 75:
        return "MEDIUM RISK", Fore.YELLOW
    else:
        return "HIGH RISK 🚨", Fore.RED

def display_result(ip, data):
    if not data or "data" not in data:
        print(Fore.RED + "Could not retrieve data for this IP.")
        return None

    d = data["data"]
    score = d.get("abuseConfidenceScore", 0)
    country = d.get("countryCode", "Unknown")
    isp = d.get("isp", "Unknown")
    domain = d.get("domain", "Unknown")
    total_reports = d.get("totalReports", 0)
    last_reported = d.get("lastReportedAt", "Never")
    usage_type = d.get("usageType", "Unknown")
    is_tor = d.get("isTor", False)
    is_public = d.get("isPublic", False)

    risk_level, color = get_risk_level(score)

    print(color + f"\n{'='*55}")
    print(color + f"  THREAT REPORT FOR: {ip}")
    print(color + f"{'='*55}")
    print(Fore.WHITE + f"  Risk Level      : " + color + f"{risk_level}")
    print(Fore.WHITE + f"  Abuse Score     : " + color + f"{score}/100")
    print(Fore.WHITE + f"  Country         : {country}")
    print(Fore.WHITE + f"  ISP             : {isp}")
    print(Fore.WHITE + f"  Domain          : {domain}")
    print(Fore.WHITE + f"  Usage Type      : {usage_type}")
    print(Fore.WHITE + f"  Total Reports   : {total_reports}")
    print(Fore.WHITE + f"  Last Reported   : {last_reported}")
    print(Fore.WHITE + f"  TOR Exit Node   : {'⚠️ YES' if is_tor else 'No'}")
    print(Fore.WHITE + f"  Public IP       : {'Yes' if is_public else 'No'}")
    print(color + f"{'='*55}\n")

    return {
        "ip": ip,
        "score": score,
        "risk_level": risk_level,
        "country": country,
        "isp": isp,
        "total_reports": total_reports,
        "is_tor": is_tor
    }

def save_chart(results):
    if not results:
        return

    ips = [r["ip"] for r in results]
    scores = [r["score"] for r in results]
    colors = []
    for s in scores:
        if s == 0:
            colors.append("#2ecc71")
        elif s < 25:
            colors.append("#f39c12")
        elif s < 75:
            colors.append("#e67e22")
        else:
            colors.append("#e74c3c")

    fig, axes = plt.subplots(1, 2, figsize=(14, 6))
    fig.suptitle('Threat Intelligence Dashboard — IP Analysis Report',
                 fontsize=13, fontweight='bold')

    # Bar chart
    bars = axes[0].bar(ips, scores, color=colors, edgecolor='black', linewidth=0.5)
    axes[0].set_title('Abuse Confidence Scores')
    axes[0].set_ylabel('Score (0-100)')
    axes[0].set_ylim(0, 110)
    axes[0].axhline(y=75, color='red', linestyle='--', alpha=0.5, label='High Risk threshold')
    axes[0].axhline(y=25, color='orange', linestyle='--', alpha=0.5, label='Low Risk threshold')
    axes[0].legend(fontsize=8)
    for bar, score in zip(bars, scores):
        axes[0].text(bar.get_x() + bar.get_width()/2., bar.get_height() + 1,
                    str(score), ha='center', va='bottom', fontweight='bold')
    plt.setp(axes[0].xaxis.get_majorticklabels(), rotation=15, ha='right', fontsize=8)

    # Risk distribution pie
    risk_counts = {"CLEAN": 0, "LOW RISK": 0, "MEDIUM RISK": 0, "HIGH RISK 🚨": 0}
    for r in results:
        risk_counts[r["risk_level"]] += 1

    non_zero = {k: v for k, v in risk_counts.items() if v > 0}
    if non_zero:
        pie_colors = []
        for k in non_zero.keys():
            if "HIGH" in k: pie_colors.append("#e74c3c")
            elif "MEDIUM" in k: pie_colors.append("#e67e22")
            elif "LOW" in k: pie_colors.append("#f39c12")
            else: pie_colors.append("#2ecc71")

        axes[1].pie(non_zero.values(), labels=non_zero.keys(),
                   colors=pie_colors, autopct='%1.1f%%', startangle=90)
        axes[1].set_title('Risk Distribution')

    plt.tight_layout()
    plt.savefig('threat_report.png', dpi=150, bbox_inches='tight')
    plt.close()
    print(Fore.GREEN + "  ✅ Chart saved as threat_report.png")

def save_json_report(results):
    report = {
        "generated_at": datetime.datetime.now().isoformat(),
        "analyst": "Mohammed Sami Amanullah",
        "total_ips_checked": len(results),
        "results": results
    }
    with open("threat_report.json", "w") as f:
        json.dump(report, f, indent=2)
    print(Fore.GREEN + "  ✅ JSON report saved as threat_report.json")

def main():
    print_banner()

    # Test IPs - mix of known malicious and clean
    test_ips = [
        "8.8.8.8",          # Google DNS - clean
        "1.1.1.1",          # Cloudflare - clean
        "185.220.101.45",   # Known TOR exit node
        "89.248.167.131",   # Known malicious scanner
        "192.168.1.1",      # Private IP
    ]

    print(Fore.CYAN + f"  Checking {len(test_ips)} IP addresses...\n")

    results = []
    for ip in test_ips:
        print(Fore.WHITE + f"  🔍 Checking {ip}...")
        data = check_ip(ip)
        result = display_result(ip, data)
        if result:
            results.append(result)

    print(Fore.CYAN + "\n" + "="*55)
    print(Fore.CYAN + "  📊 SUMMARY")
    print(Fore.CYAN + "="*55)
    high_risk = [r for r in results if "HIGH" in r["risk_level"]]
    print(Fore.WHITE + f"  Total IPs Checked : {len(results)}")
    print(Fore.WHITE + f"  High Risk IPs     : " +
          (Fore.RED if high_risk else Fore.GREEN) + str(len(high_risk)))
    print(Fore.WHITE + f"  TOR Exit Nodes    : {sum(1 for r in results if r['is_tor'])}")

    print(Fore.CYAN + "\n  Saving reports...")
    save_chart(results)
    save_json_report(results)

    print(Fore.CYAN + "\n" + "="*55)
    print(Fore.GREEN + "  ✅ DASHBOARD COMPLETE!")
    print(Fore.CYAN + "="*55 + "\n")

if __name__ == "__main__":
    main()