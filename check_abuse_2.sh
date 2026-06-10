#!/bin/bash
API_KEY=$(grep -v '^#' .env | grep 'ABUSEIPDB_API_KEY' | cut -d '=' -f 2 | tr -d '"'\')
INPUT_FILE="ipsmal.txt"
OUTPUT_FILE="results.txt"

# Create a formatted header for the output file
echo -e "IP Address\tAbuse Score\tTotal Reports\tLast Reported\nReporters & Comments\nCategories" > $OUTPUT_FILE
echo -e "------------------------------------------------------------------------------------------------------------" >> $OUTPUT_FILE

while read ip; do
    echo "Checking $ip..."
    
    # Query AbuseIPDB API
    response=$(curl -s -G https://api.abuseipdb.com/api/v2/check \
        --data-urlencode "ipAddress=$ip" \
        -d maxAgeInDays=90 \
        -H "Key: $API_KEY" \
        -H "Accept: application/json")

    # Handling null values safely with default fallbacks
    abuse_score=$(echo $response | jq '.data.abuseConfidenceScore // 0')
    total_reports=$(echo $response | jq '.data.totalReports // 0')
    last_reported=$(echo $response | jq -r '.data.lastReportedAt // "N/A"')

    # Extract and format multiple comments & reporters in separate lines
    reports_formatted=$(echo $response | jq -r '.data.reports | if . == null or length == 0 then "No reports available" else sort_by(.timestamp) | reverse | map("\(.reportedBy // "Unknown"): \(.comment // "N/A")") | join("\n") end')

    categories=$(echo $response | jq -r '.data.reports | if . == null or length == 0 then "Unknown" else map(.categories[] // "Unknown") | join(", ") end')

    # Append formatted data to the output file
    echo -e "$ip\t$abuse_score\t$total_reports\t$last_reported\n$reports_formatted\n$categories\n" >> $OUTPUT_FILE
done < $INPUT_FILE

echo "Detailed abuse report saved to $OUTPUT_FILE"
