import os
import re
import socket
import json
import urllib.request
import urllib.error
import time
from datetime import datetime

# Load environment variables manually to avoid extra dependencies
def load_env():
    env_vars = {}
    script_dir = os.path.dirname(os.path.abspath(__file__))
    # Check current directory, script directory, and parent of script directory
    possible_paths = [
        os.path.join(os.getcwd(), '.env'),
        os.path.join(script_dir, '.env'),
        os.path.join(script_dir, '..', '.env')
    ]
    for path in possible_paths:
        if os.path.exists(path):
            with open(path) as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith('#') and '=' in line:
                        key, value = line.split('=', 1)
                        # Remove possible quotes around the value
                        env_vars[key.strip()] = value.strip().strip('"').strip("'")
            return env_vars
    return env_vars

env = load_env()
ABUSEIPDB_API_KEY = env.get("ABUSEIPDB_API_KEY")
VT_API_KEY = env.get("VIRUSTOTAL_API_KEY")

INPUT_FILE = "ips_hashes/ipnhashes150426"
OUTPUT_DIR = "result"

def check_abuseipdb(ip):
    if not ABUSEIPDB_API_KEY:
        return None
    url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90"
    headers = {
        'Accept': 'application/json',
        'Key': ABUSEIPDB_API_KEY
    }
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req) as response:
            data = json.loads(response.read().decode())
            return data.get('data')
    except Exception as e:
        return None

def check_virustotal(resource):
    default_resp = {
        "detections": "-", "threat_label": "-", "file_type": "-", 
        "tags": "-", "first_seen": "-", "submissions": "-", "yara": "-"
    }
    if not VT_API_KEY:
        return default_resp
    
    # VirusTotal API v3 for files/hashes
    url = f"https://www.virustotal.com/api/v3/files/{resource}"
    headers = {
        'x-apikey': VT_API_KEY
    }
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req) as response:
            data = json.loads(response.read().decode())
            attributes = data.get('data', {}).get('attributes', {})
            
            # 1. Detections
            stats = attributes.get('last_analysis_stats', {})
            malicious = stats.get('malicious', 0)
            total = sum(stats.values())
            detections = f"{malicious}/{total}" if total > 0 else "-"
            
            # 2. Suggested Threat Label
            threat_label = attributes.get('popular_threat_classification', {}).get('suggested_threat_label', '-')
            
            # 3. File Type
            file_type = attributes.get('type_description', '-')
            
            # 4. Tags
            tags_list = attributes.get('tags', [])
            tags = ",".join(tags_list) if tags_list else "-"
            
            # 5. First Seen Date
            first_seen_ts = attributes.get('first_submission_date')
            first_seen = datetime.fromtimestamp(first_seen_ts).strftime('%Y-%m-%d') if first_seen_ts else "-"
            
            # 6. Submission Count
            submissions = str(attributes.get('times_submitted', '-'))
            
            # 7. Crowdsourced Yara Results
            yara_results = attributes.get('crowdsourced_yara_results', [])
            yara_rules = [y.get('rule_name') for y in yara_results if y.get('rule_name')]
            yara = ",".join(yara_rules[:3]) if yara_rules else "-"
            
            return {
                "detections": detections,
                "threat_label": threat_label,
                "file_type": file_type,
                "tags": tags,
                "first_seen": first_seen,
                "submissions": submissions,
                "yara": yara
            }
    except urllib.error.HTTPError as e:
        if e.code == 404:
            default_resp["detections"] = "Not Found"
            return default_resp
        default_resp["detections"] = f"Error {e.code}"
        return default_resp
    except Exception as e:
        default_resp["detections"] = "Error"
        return default_resp

def categorize_item(item):
    if re.match(r'^\d{1,3}(\.\d{1,3}){3}$', item):
        return "IP"
    elif re.match(r'^[a-fA-F0-9]{64}$', item):
        return "SHA256 Hash"
    elif re.match(r'^[a-fA-F0-9]{32}$', item):
        return "MD5 Hash"
    elif re.match(r'^[a-p]{32}$', item):
        return "Chrome Extension ID"
    elif re.match(r'^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$', item):
        if item.lower().endswith(('.js', '.tar.gz', '.zip', '.exe', '.dll', '.bin', '.sh')):
            return "Filename/Resource"
        return "Domain"
    elif '/' in item or 'http' in item:
        return "URL"
    else:
        return "Unknown"

def main():
    script_dir = os.path.dirname(os.path.abspath(__file__))
    output_dir_path = os.path.join(script_dir, OUTPUT_DIR)
    
    ips_dir = os.path.join(output_dir_path, "ips")
    hashes_dir = os.path.join(output_dir_path, "hashes")
    os.makedirs(ips_dir, exist_ok=True)
    os.makedirs(hashes_dir, exist_ok=True)
    
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    ips_output_file = os.path.join(ips_dir, f"ips_report_{timestamp}.txt")
    hashes_output_file = os.path.join(hashes_dir, f"hashes_report_{timestamp}.txt")
    other_output_file = os.path.join(output_dir_path, f"other_report_{timestamp}.txt")
    
    input_path = os.path.join(script_dir, INPUT_FILE)
    
    if not os.path.exists(input_path):
        print(f"Error: Input file {input_path} not found.")
        return

    with open(input_path, 'r') as f:
        seen = set()
        lines = []
        for line in f:
            item = line.strip()
            if item and item not in seen:
                seen.add(item)
                lines.append(item)
        
    print(f"Found {len(lines)} unique items to check.")
    
    counts = {
        "IP": 0, "SHA256 Hash": 0, "MD5 Hash": 0, "Chrome Extension ID": 0,
        "Domain": 0, "URL": 0, "Filename/Resource": 0, "Unknown": 0
    }

    vt_lookup_count = 0
    with open(ips_output_file, 'w') as f_ips, \
         open(hashes_output_file, 'w') as f_hashes, \
         open(other_output_file, 'w') as f_other:
         
        f_ips.write("Indicator\tType\tResolved IP\tAbuse Score\tTotal Reports\tCategories\n")
        f_ips.write("-" * 120 + "\n")
        
        f_hashes.write("Indicator\tType\tDetections\tThreat Label\tFile Type\tTags\tFirst Seen\tSubmissions\tYara Rules\tVT Link\n")
        f_hashes.write("-" * 180 + "\n")
        
        f_other.write("Indicator\tType\tNotes\n")
        f_other.write("-" * 80 + "\n")
        
        for item in lines:
            indicator_type = categorize_item(item)
            counts[indicator_type] = counts.get(indicator_type, 0) + 1
            
            if "Hash" in indicator_type:
                vt_data = {
                    "detections": "-", "threat_label": "-", "file_type": "-",
                    "tags": "-", "first_seen": "-", "submissions": "-", "yara": "-"
                }
                
                if VT_API_KEY:
                    if vt_lookup_count > 0 and vt_lookup_count % 4 == 0:
                        print("VirusTotal rate limit reached. Waiting 60 seconds...")
                        time.sleep(65)
                    
                    print(f"VT Lookup for hash: {item}...")
                    vt_data = check_virustotal(item)
                    vt_lookup_count += 1
                
                vt_link = f"https://www.virustotal.com/gui/file/{item}"
                f_hashes.write(f"{item}\t{indicator_type}\t{vt_data['detections']}\t{vt_data['threat_label']}\t{vt_data['file_type']}\t{vt_data['tags']}\t{vt_data['first_seen']}\t{vt_data['submissions']}\t{vt_data['yara']}\t{vt_link}\n")

            elif indicator_type in ["IP", "Domain"]:
                ip_to_check = item if indicator_type == "IP" else None
                if indicator_type == "Domain":
                    try:
                        domain = item.split('/')[0]
                        ip_to_check = socket.gethostbyname(domain)
                        print(f"Resolved {domain} to {ip_to_check}")
                    except socket.gaierror:
                        ip_to_check = "-"
                
                print(f"Checking {item} ({indicator_type})...")
                score, total_reports, categories = "-", "-", "-"
                if ip_to_check and ip_to_check != "-":
                    data = check_abuseipdb(ip_to_check)
                    if data:
                        score = data.get('abuseConfidenceScore', 0)
                        total_reports = data.get('totalReports', 0)
                        reports = data.get('reports', [])
                        if reports:
                            cats = set()
                            for r in reports:
                                cats.update(r.get('categories', []))
                            if cats:
                                categories = ",".join(map(str, cats))
                        else:
                            categories = "-"
                    else:
                        score, total_reports, categories = "Error", "Error", "Error"
                
                f_ips.write(f"{item}\t{indicator_type}\t{ip_to_check or '-'}\t{score}\t{total_reports}\t{categories}\n")

            else:
                notes = "-"
                if indicator_type == "Chrome Extension ID":
                    notes = f"VT Link: https://www.virustotal.com/gui/search/{item}"
                elif indicator_type == "URL":
                    notes = f"VT Link: https://www.virustotal.com/gui/url/{item}"
                f_other.write(f"{item}\t{indicator_type}\t{notes}\n")

        summary_text = "\n" + "=" * 30 + "\nSUMMARY\n" + "=" * 30 + "\n"
        for k, v in counts.items():
            summary_text += f"{k}: {v}\n"
        
        f_ips.write(summary_text)
        f_hashes.write(summary_text)
        f_other.write(summary_text)

    print(f"\nDetailed abuse reports saved to:")
    print(f"IPs/Domains: {ips_output_file}")
    print(f"Hashes: {hashes_output_file}")
    print(f"Others: {other_output_file}")

if __name__ == "__main__":
    main()