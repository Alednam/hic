#!/bin/bash
while read ip; do
    echo "$ip: $(dig -x $ip +short)" >> dns_results_dept.txt
done < ips.txt
