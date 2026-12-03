# Raspberry Pi 4 local component processing

| Operation | n | Mean (ms) | SD (ms) | Median (ms) | P95 (ms) | 95% CI for mean (ms) | Mean CPU (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|
| RBVP generation | 150 | 524.064 | 2.216 | 523.102 | 528.657 | 522.846–526.231 | 524.021 |
| RBVP verification | 150 | 513.430 | 2.292 | 512.450 | 518.405 | 512.118–515.675 | 513.418 |
| RAC issuance | 150 | 0.423 | 0.079 | 0.409 | 0.490 | 0.412–0.431 | 0.426 |
| RAC request generation | 150 | 0.212 | 0.048 | 0.192 | 0.273 | 0.204–0.218 | 0.215 |
| RAC request verification | 150 | 0.871 | 0.100 | 0.839 | 1.027 | 0.864–0.879 | 0.876 |

Each credential contains eight attributes. The three credentials disclose nine attributes in total. Timing is local to a single host. Intervals resample whole rounds.
