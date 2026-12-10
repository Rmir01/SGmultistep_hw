# Before-and-After Mitigation Comparison (30% & 60% Budgets: Greedy vs. Exact Optimal)

Total mitigation catalog cost = EUR 246,700 (30% cap = EUR 74,010, 60% cap = EUR 148,020).

| Strategy | Scenario | Goal ID | Target State | Baseline Risk | Post-Mitigation Risk | Risk Reduction (%) | Baseline Paths | Surviving Paths | Budget Spent | Selected Mitigations |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Baseline (0%) | S1 | G1 | ROOT@H20 | 7.3751 | 7.3751 | 0.0% | 16308 | 16308 | EUR 0 / 246,700 (0.0%) | None |
| Baseline (0%) | S1 | G2 | ROOT@H13 | 10.5440 | 10.5440 | 0.0% | 11547 | 11547 | EUR 0 / 246,700 (0.0%) | None |
| Baseline (0%) | S1 | G3 | USER@H21 | 2.3124 | 2.3124 | 0.0% | 94 | 94 | EUR 0 / 246,700 (0.0%) | None |
| Baseline (0%) | S2 | G1 | ROOT@H20 | 7.3751 | 7.3751 | 0.0% | 118319 | 118319 | EUR 0 / 246,700 (0.0%) | None |
| Baseline (0%) | S2 | G2 | ROOT@H13 | 25.0278 | 25.0278 | 0.0% | 84900 | 84900 | EUR 0 / 246,700 (0.0%) | None |
| Baseline (0%) | S2 | G3 | USER@H21 | 2.9010 | 2.9010 | 0.0% | 856 | 856 | EUR 0 / 246,700 (0.0%) | None |
| 30% Budget — Greedy | S1 | G1 | ROOT@H20 | 7.3751 | 0.0000 | 100.0% | 16308 | 0 | EUR 18,500 / 246,700 (7.5%) | M07, M09, M17 |
| 30% Budget — Greedy | S1 | G2 | ROOT@H13 | 10.5440 | 0.0000 | 100.0% | 11547 | 0 | EUR 18,500 / 246,700 (7.5%) | M07, M09, M17 |
| 30% Budget — Greedy | S1 | G3 | USER@H21 | 2.3124 | 0.0000 | 100.0% | 94 | 0 | EUR 18,500 / 246,700 (7.5%) | M07, M09, M17 |
| 30% Budget — Greedy | S2 | G1 | ROOT@H20 | 7.3751 | 0.0000 | 100.0% | 118319 | 0 | EUR 18,500 / 246,700 (7.5%) | M07, M09, M17 |
| 30% Budget — Greedy | S2 | G2 | ROOT@H13 | 25.0278 | 0.0000 | 100.0% | 84900 | 0 | EUR 18,500 / 246,700 (7.5%) | M07, M09, M17 |
| 30% Budget — Greedy | S2 | G3 | USER@H21 | 2.9010 | 0.0000 | 100.0% | 856 | 0 | EUR 18,500 / 246,700 (7.5%) | M07, M09, M17 |
| 30% Budget — Exact Optimal | S1 | G1 | ROOT@H20 | 7.3751 | 0.0000 | 100.0% | 16308 | 0 | EUR 18,500 / 246,700 (7.5%) | M07, M09, M17 |
| 30% Budget — Exact Optimal | S1 | G2 | ROOT@H13 | 10.5440 | 0.0000 | 100.0% | 11547 | 0 | EUR 18,500 / 246,700 (7.5%) | M07, M09, M17 |
| 30% Budget — Exact Optimal | S1 | G3 | USER@H21 | 2.3124 | 0.0000 | 100.0% | 94 | 0 | EUR 18,500 / 246,700 (7.5%) | M07, M09, M17 |
| 30% Budget — Exact Optimal | S2 | G1 | ROOT@H20 | 7.3751 | 0.0000 | 100.0% | 118319 | 0 | EUR 18,500 / 246,700 (7.5%) | M07, M09, M17 |
| 30% Budget — Exact Optimal | S2 | G2 | ROOT@H13 | 25.0278 | 0.0000 | 100.0% | 84900 | 0 | EUR 18,500 / 246,700 (7.5%) | M07, M09, M17 |
| 30% Budget — Exact Optimal | S2 | G3 | USER@H21 | 2.9010 | 0.0000 | 100.0% | 856 | 0 | EUR 18,500 / 246,700 (7.5%) | M07, M09, M17 |
| 60% Budget — Greedy | S1 | G1 | ROOT@H20 | 7.3751 | 0.0000 | 100.0% | 16308 | 0 | EUR 18,500 / 246,700 (7.5%) | M07, M09, M17 |
| 60% Budget — Greedy | S1 | G2 | ROOT@H13 | 10.5440 | 0.0000 | 100.0% | 11547 | 0 | EUR 18,500 / 246,700 (7.5%) | M07, M09, M17 |
| 60% Budget — Greedy | S1 | G3 | USER@H21 | 2.3124 | 0.0000 | 100.0% | 94 | 0 | EUR 18,500 / 246,700 (7.5%) | M07, M09, M17 |
| 60% Budget — Greedy | S2 | G1 | ROOT@H20 | 7.3751 | 0.0000 | 100.0% | 118319 | 0 | EUR 18,500 / 246,700 (7.5%) | M07, M09, M17 |
| 60% Budget — Greedy | S2 | G2 | ROOT@H13 | 25.0278 | 0.0000 | 100.0% | 84900 | 0 | EUR 18,500 / 246,700 (7.5%) | M07, M09, M17 |
| 60% Budget — Greedy | S2 | G3 | USER@H21 | 2.9010 | 0.0000 | 100.0% | 856 | 0 | EUR 18,500 / 246,700 (7.5%) | M07, M09, M17 |
| 60% Budget — Exact Optimal | S1 | G1 | ROOT@H20 | 7.3751 | 0.0000 | 100.0% | 16308 | 0 | EUR 18,500 / 246,700 (7.5%) | M07, M09, M17 |
| 60% Budget — Exact Optimal | S1 | G2 | ROOT@H13 | 10.5440 | 0.0000 | 100.0% | 11547 | 0 | EUR 18,500 / 246,700 (7.5%) | M07, M09, M17 |
| 60% Budget — Exact Optimal | S1 | G3 | USER@H21 | 2.3124 | 0.0000 | 100.0% | 94 | 0 | EUR 18,500 / 246,700 (7.5%) | M07, M09, M17 |
| 60% Budget — Exact Optimal | S2 | G1 | ROOT@H20 | 7.3751 | 0.0000 | 100.0% | 118319 | 0 | EUR 18,500 / 246,700 (7.5%) | M07, M09, M17 |
| 60% Budget — Exact Optimal | S2 | G2 | ROOT@H13 | 25.0278 | 0.0000 | 100.0% | 84900 | 0 | EUR 18,500 / 246,700 (7.5%) | M07, M09, M17 |
| 60% Budget — Exact Optimal | S2 | G3 | USER@H21 | 2.9010 | 0.0000 | 100.0% | 856 | 0 | EUR 18,500 / 246,700 (7.5%) | M07, M09, M17 |
