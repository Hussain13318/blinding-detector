# Evaluation summary

## Seed 42: detections and delay (minutes)

| Scenario | Method A | Method B | Method C |
|---|---:|---:|---:|
| S0 | no / n/a | no / n/a | no / n/a |
| S1 | no / n/a | yes / 9.0 | yes / 0.0 |
| S2 | no / n/a | no / n/a | yes / 0.0 |
| S3 | no / n/a | yes / 9.0 | yes / 0.0 |
| S4 | yes / 1.0 | yes / 10.0 | yes / 0.0 |
| S5 | no / n/a | no / n/a | no / n/a |

## Detected counts across three sets

| Scenario | Method A | Method B | Method C |
|---|---:|---:|---:|
| S0 | 0/3 | 0/3 | 0/3 |
| S1 | 0/3 | 3/3 | 3/3 |
| S2 | 0/3 | 0/3 | 3/3 |
| S3 | 0/3 | 3/3 | 3/3 |
| S4 | 3/3 | 3/3 | 3/3 |
| S5 | 0/3 | 0/3 | 0/3 |

## Normal-training false alarms

Counts are flagged windows over the 72-hour normal training file; rate is per 24 hours.

| Method | False-alarm windows | Per 24 hours |
|---|---:|---:|
| A | 0 | 0.000 |
| B | 0 | 0.000 |
| C | 0 | 0.000 |

## Negative scenarios: false alarms

S0 and S5 each contain about 3 hours of logs, which is a very small sample. Counts are false-alarm windows; rate is scaled to 24 hours.

| Set | Scenario | Method | False-alarm windows | Per 24 hours |
|---|---|---|---:|---:|
| seed42 | S0 | A | 0 | 0.000 |
| seed42 | S0 | B | 0 | 0.000 |
| seed42 | S0 | C | 0 | 0.000 |
| seed42 | S5 | A | 0 | 0.000 |
| seed42 | S5 | B | 0 | 0.000 |
| seed42 | S5 | C | 0 | 0.000 |
| rep43 | S0 | A | 0 | 0.000 |
| rep43 | S0 | B | 0 | 0.000 |
| rep43 | S0 | C | 0 | 0.000 |
| rep43 | S5 | A | 0 | 0.000 |
| rep43 | S5 | B | 0 | 0.000 |
| rep43 | S5 | C | 0 | 0.000 |
| rep44 | S0 | A | 0 | 0.000 |
| rep44 | S0 | B | 0 | 0.000 |
| rep44 | S0 | C | 0 | 0.000 |
| rep44 | S5 | A | 0 | 0.000 |
| rep44 | S5 | B | 0 | 0.000 |
| rep44 | S5 | C | 0 | 0.000 |

## Window-level metrics

Average is the macro-average of defined per-set metrics; undefined metrics are excluded.

| Set | Method | Precision | Recall | F1 | TP | FP | FN |
|---|---|---:|---:|---:|---:|---:|---:|
| seed42 | A | 1.000 | 0.013 | 0.026 | 1 | 0 | 74 |
| seed42 | B | 1.000 | 0.440 | 0.611 | 33 | 0 | 42 |
| seed42 | C | 1.000 | 0.827 | 0.905 | 62 | 0 | 13 |
| rep43 | A | 1.000 | 0.013 | 0.026 | 1 | 0 | 74 |
| rep43 | B | 1.000 | 0.440 | 0.611 | 33 | 0 | 42 |
| rep43 | C | 1.000 | 0.827 | 0.905 | 62 | 0 | 13 |
| rep44 | A | 1.000 | 0.013 | 0.026 | 1 | 0 | 74 |
| rep44 | B | 1.000 | 0.440 | 0.611 | 33 | 0 | 42 |
| rep44 | C | 1.000 | 0.827 | 0.905 | 62 | 0 | 13 |
| Average | A | 1.000 | 0.013 | 0.026 | n/a | n/a | n/a |
| Average | B | 1.000 | 0.440 | 0.611 | n/a | n/a | n/a |
| Average | C | 1.000 | 0.827 | 0.905 | n/a | n/a | n/a |

## Seed 42 Method C confusion matrix

See `confusion_matrix_C.png` (rows: actual normal/tamper; columns: predicted no-alert/alert).

Counts: TN=1005, FP=0, FN=13, TP=62.

## Missed expected detections

- seed42 S1 Method A
- seed42 S2 Method A
- seed42 S2 Method B
- seed42 S3 Method A
- rep43 S1 Method A
- rep43 S2 Method A
- rep43 S2 Method B
- rep43 S3 Method A
- rep44 S1 Method A
- rep44 S2 Method A
- rep44 S2 Method B
- rep44 S3 Method A

## False alarms outside tamper

- None.

## Ablation false alarms

AI-only means raw Isolation Forest flagged windows; MIN silence windows affects Method C only.

| Window minutes | Contamination | MIN silence windows | Variant | S0 FP windows | S5 FP windows | Normal-train FP windows |
|---:|---:|---:|---|---:|---:|---:|
| 1 | 0.01 | 1 | AI-only | 4 | 2 | 44 |
| 1 | 0.01 | 3 | AI-only | 4 | 2 | 44 |
| 1 | 0.01 | 5 | AI-only | 4 | 2 | 44 |
| 1 | 0.02 | 1 | AI-only | 5 | 4 | 87 |
| 1 | 0.02 | 3 | AI-only | 5 | 4 | 87 |
| 1 | 0.02 | 5 | AI-only | 5 | 4 | 87 |
| 1 | 0.05 | 1 | C | 0 | 4 | 0 |
| 1 | 0.05 | 1 | AI-only | 5 | 9 | 216 |
| 1 | 0.05 | 3 | C | 0 | 4 | 0 |
| 1 | 0.05 | 3 | AI-only | 5 | 9 | 216 |
| 1 | 0.05 | 5 | AI-only | 5 | 9 | 216 |
| 5 | 0.01 | 1 | AI-only | 0 | 0 | 9 |
| 5 | 0.01 | 3 | AI-only | 0 | 0 | 9 |
| 5 | 0.01 | 5 | AI-only | 0 | 0 | 9 |
| 5 | 0.02 | 1 | AI-only | 1 | 1 | 18 |
| 5 | 0.02 | 3 | AI-only | 1 | 1 | 18 |
| 5 | 0.02 | 5 | AI-only | 1 | 1 | 18 |
| 5 | 0.05 | 1 | AI-only | 3 | 1 | 44 |
| 5 | 0.05 | 3 | AI-only | 3 | 1 | 44 |
| 5 | 0.05 | 5 | AI-only | 3 | 1 | 44 |
