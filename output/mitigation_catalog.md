# Candidate Security Mitigation Catalog (network.json)

Total candidate mitigations: 18 | Total catalog cost: EUR 246,700 | 30% Budget = EUR 74,010 | 60% Budget = EUR 148,020.

| ID | Mitigation Name | Type | Mechanism | Cost (EUR) | ATT&CK Course of Action | Description |
| --- | --- | --- | --- | --- | --- | --- |
| M01 | Patch Apache httpd on H01 | patch | remove_cve | 4,000 | M1051: Update Software | Patch CVE-2021-41773 on H01. |
| M02 | Patch Exchange on H03 | patch | remove_cve | 9,000 | M1051: Update Software | Patch CVE-2021-26855 on H03. |
| M03 | Patch Pulse Secure on H04 | patch | remove_cve | 6,000 | M1051: Update Software | Patch CVE-2019-11510 on H04. |
| M04 | Retire vsftpd, move to SFTP on H05 | patch | remove_cve | 3,000 | M1051: Update Software | Patch CVE-2011-2523 on H05. |
| M05 | Patch Windows 7 workstations (upgrade to Windows 10) | patch | remove_cve | 25,000 | M1051: Update Software | Patch CVE-2017-0144 on H07, CVE-2019-0708 on H08. |
| M06 | Patch Struts on H17 | patch | remove_cve | 5,000 | M1051: Update Software | Patch CVE-2017-5638 on H17. |
| M07 | Patch Zerologon and enforce secure channel on H13 | patch | remove_cve | 3,000 | M1051: Update Software | Patch CVE-2020-1472 on H13. |
| M08 | Patch Linux local privilege escalations (polkit, sudo) fleet-wide | patch | remove_cve | 8,000 | M1051: Update Software | Patch CVE-2021-4034 on H09, CVE-2021-3156 on H11, CVE-2021-4034 on H21, CVE-2021-3156 on H25. |
| M09 | Upgrade MySQL and kernel on H20 | patch | remove_cve | 15,000 | M1051: Update Software | Patch CVE-2012-2122 on H20, CVE-2016-5195 on H20. |
| M10 | Block direct DMZ to DB flow (H01 to H20), route via application tier | block_flow | remove_link | 12,000 | M1030: Network Segmentation | Block firewall flows: H01->H20:3306. |
| M11 | Segment corp-lan from server-lan (allow only AD and file services) | block_flow | remove_link | 30,000 | M1030: Network Segmentation | Block firewall flows: corp-lan->server-lan:8080, corp-lan->server-lan:8090, corp-lan->server-lan:443. |
| M12 | Remove cached domain-admin credentials from H11 (tiered admin model, LAPS) | remove_trust | remove_link | 10,000 | M1026: Privileged Account Management | Revoke trust relations T6, T9, T4. |
| M13 | Restrict VPN pool: block H04 to corp-lan except required ports | block_flow | remove_link | 7,000 | M1030: Network Segmentation | Block firewall flows: H04->corp-lan:445, H04->corp-lan:3389, H04->corp-lan:22. |
| M14 | Deploy EDR on all servers (halves exploit success: x2 mean time to attack) | scale_time | reduce_likelihood | 45,000 | M1040: Behavior Prevention on Endpoint | Scale mean time to exploit by 2.0x (lambda_k * 0.50) across all-hosts. |
| M15 | Patch Grafana and Confluence | patch | remove_cve | 4,000 | M1051: Update Software | Patch CVE-2021-43798 on H27, CVE-2022-26134 on H15. |
| M16 | Rotate default printer password | fix_misconfig | remove_link | 200 | M1032: Multi-factor Authentication / Hardening | Remediate misconfiguration(s) MC1. |
| M17 | Disable SSH password login and enable lockout on H26 | fix_misconfig | remove_link | 500 | M1032: Multi-factor Authentication / Hardening | Remediate misconfiguration(s) MC2. |
| M18 | Full network IDS (detection only, no effect on path feasibility) | detect_only | detect_only | 60,000 | M1047: Audit / Network Intrusion Detection | Passive detection only; does not alter path feasibility or sojourn rates. |
