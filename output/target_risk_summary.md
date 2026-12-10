# Target Goal Risk Summary (Maximum Risk over Attack Paths)

Target risk per (Scenario, Goal) pair computed as max_{AP_i} Risk(AP_i).

| Scenario | Goal ID | Goal Description | Target State | Path Count | Target Risk (Max) | Top Path ID | Min Hops | Enumeration Time (ms) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| S1 | G1 | Exfiltrate customer PII | ROOT@H20 | 16308 | 7.3751 | AP-1041 | 2 | 255.934 |
| S1 | G2 | Take over the domain | ROOT@H13 | 11547 | 10.544 | AP-17928 | 2 | 129.428 |
| S1 | G3 | Read payroll and ledger | USER@H21 | 94 | 2.3124 | AP-27871 | 6 | 118.077 |
| S2 | G1 | Exfiltrate customer PII | ROOT@H20 | 118319 | 7.3751 | AP-114318 | 2 | 2114.5 |
| S2 | G2 | Take over the domain | ROOT@H13 | 84900 | 25.0278 | AP-171726 | 1 | 1198.558 |
| S2 | G3 | Read payroll and ledger | USER@H21 | 856 | 2.901 | AP-231169 | 4 | 838.963 |
