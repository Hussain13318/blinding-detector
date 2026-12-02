# Extra evaluation

Model: trained once on normal_train.csv with 1-minute windows and contamination 0.01.

## Part 1 - Method C window breakdown (seed 42)

| Scenario | Tamper windows | TP | FN | FP |
|---|---:|---:|---:|---:|
| S0 | 0 | 0 | 0 | 0 |
| S1 | 31 | 30 | 1 | 0 |
| S2 | 11 | 1 | 10 | 0 |
| S3 | 11 | 10 | 1 | 0 |
| S4 | 22 | 21 | 1 | 0 |
| S5 | 0 | 0 | 0 | 0 |

### False-negative window starts

**S1:**

- 2026-11-10T13:30:00+00:00

**S2:**

- 2026-11-10T13:01:00+00:00
- 2026-11-10T13:02:00+00:00
- 2026-11-10T13:03:00+00:00
- 2026-11-10T13:04:00+00:00
- 2026-11-10T13:05:00+00:00
- 2026-11-10T13:06:00+00:00
- 2026-11-10T13:07:00+00:00
- 2026-11-10T13:08:00+00:00
- 2026-11-10T13:09:00+00:00
- 2026-11-10T13:10:00+00:00

**S3:**

- 2026-11-10T13:10:00+00:00

**S4:**

- 2026-11-10T13:21:00+00:00


## Part 2 - Method C with and without AI

C without AI builds correlator silence periods from Baseline B (`b_flag`) rather than Isolation Forest flags. All other pipeline steps are unchanged.

| Set | Scenario | C full detected | Delay min | False-alarm windows | C without AI detected | Delay min | False-alarm windows |
|---|---|---|---:|---:|---|---:|---:|
| seed42 | S0 | no | n/a | 0 | no | n/a | 0 |
| seed42 | S1 | yes | 0.0 | 0 | yes | 0.0 | 0 |
| seed42 | S2 | yes | 0.0 | 0 | yes | 0.0 | 0 |
| seed42 | S3 | yes | 0.0 | 0 | yes | 0.0 | 0 |
| seed42 | S4 | yes | 0.0 | 0 | yes | 0.0 | 0 |
| seed42 | S5 | no | n/a | 0 | no | n/a | 0 |
| rep43 | S0 | no | n/a | 0 | no | n/a | 0 |
| rep43 | S1 | yes | 0.0 | 0 | yes | 0.0 | 0 |
| rep43 | S2 | yes | 0.0 | 0 | yes | 0.0 | 0 |
| rep43 | S3 | yes | 0.0 | 0 | yes | 0.0 | 0 |
| rep43 | S4 | yes | 0.0 | 0 | yes | 0.0 | 0 |
| rep43 | S5 | no | n/a | 0 | no | n/a | 0 |
| rep44 | S0 | no | n/a | 0 | no | n/a | 0 |
| rep44 | S1 | yes | 0.0 | 0 | yes | 0.0 | 0 |
| rep44 | S2 | yes | 0.0 | 0 | yes | 0.0 | 0 |
| rep44 | S3 | yes | 0.0 | 0 | yes | 0.0 | 0 |
| rep44 | S4 | yes | 0.0 | 0 | yes | 0.0 | 0 |
| rep44 | S5 | no | n/a | 0 | no | n/a | 0 |

### normal_train.csv false-alarm windows

| Variant | False-alarm windows |
|---|---:|
| C full | 0 |
| C without AI | 0 |
