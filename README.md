# 🔐 Threat Intelligence Dashboard

**By Mohammed Sami Amanullah**
MSc Cybersecurity Risk Management, University of Galway, Ireland

---

## 📌 What This Project Does
A real-time threat intelligence tool that checks IP addresses against
the AbuseIPDB database — used by SOC analysts worldwide.
Automatically classifies IPs as Clean, Low, Medium or High Risk.

## 📊 Sample Results
- Total IPs Checked: 5
- High Risk IPs Detected: 2
- TOR Exit Nodes Found: 1

![Dashboard](threat_report.png)

## 🎯 Why It Matters
- SOC analysts use threat intel tools like this daily
- Automates IP reputation checking saving investigation time
- Maps to NIST CSF: Identify (ID.RA-2), Detect (DE.AE-2)
- Uses AbuseIPDB — real industry threat intelligence source

## 🛠️ Tech Stack
- Python 3.x
- AbuseIPDB API (real threat intelligence feed)
- requests, pandas, matplotlib, colorama

## 🚀 How to Run
1. Clone this repo
2. Install requirements:
   pip install requests pandas matplotlib colorama
3. Get a free API key from abuseipdb.com
4. Add your key to the API_KEY variable
5. Run: python threat_dashboard.py

## 📚 Skills Demonstrated
- Threat Intelligence & OSINT
- REST API integration
- Security data analysis
- Risk classification
- NIST Framework mapping