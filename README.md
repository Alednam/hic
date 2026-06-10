# Security & Abuse Check Tools

This repository contains a collection of scripts and tools for performing security checks, abuse reporting (via AbuseIPDB), threat intelligence lookups (via VirusTotal), and network enumerations.

## Setup Instructions

1. **Environment Variables:**
   Copy the example environment file and fill in your API keys to authenticate with the external services:
   ```bash
   cp .env.example .env
   ```
   *Note: For security reasons, the `.env` file is excluded from Git tracking.*

2. **Python Environment:**
   Set up a virtual environment and install the required dependencies using the `requirements.txt` file:
   ```bash
   python3 -m venv venv
   source venv/bin/activate
   pip install -r requirements.txt
   ```

3. **Seeding Data:**
   Many scripts require input files containing target IPs, domains, or hashes. To prevent accidental leakage of sensitive targets or investigation data, all `*.txt` and `*.csv` files (except those explicitly tracked) are ignored by version control. 

   Please check the `README.md` files within the individual directories (like `falcon/`, `UNOC/`, `nslookup/`) for specific instructions on where to place your seeded input files and what formats they require.

## Project Structure
- `falcon/`: Tooling for detailed hash, IP, and domain lookups via VT and AbuseIPDB.
- `UNC/`: Vulnerability and pentest reporting tools.
- `nslookup/`: Scripts for performing bulk DNS resolution and lookups.
- `ddos/`: DDoS simulation/testing tools (e.g., slowloris).
# hic
