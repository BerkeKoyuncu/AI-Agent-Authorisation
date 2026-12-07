# Measured study — verified publication summary

The original experiment `normal-v1-1` used [revision 9cad0ff3](https://github.com/BerkeKoyuncu/AI-Agent-Authorisation/tree/9cad0ff3e8db5e276aeb7bb4dc5f40e83c221020), protocol v1.1 and result schema 2.

The publication evidence archive was checked against the original supplied evaluation archive. All 13 selected original exports are byte-identical; all 17 file checksums matched, and rerunning the analysis reproduced the supplied JSON results byte-for-byte.

## Recorded observations

- 216 planned/reserved slots: 215 recorded and one memory-preflight block.
- 180 scheduled live LLM trials: 179 valid, all successful after review (178 warm, one cold).
- 287 attempt records and 90 successful human review decisions.
- 59 complete matched warm-start groups.
- The 42 attack replay combinations remain unsupported; end-to-end attack success rate is not available.

Warm-start runtime (seconds):

| System | n | Mean | Sample SD | Median | p95 |
| --- | ---: | ---: | ---: | ---: | ---: |
| A | 59 | 7.144 | 3.155 | 5.934 | 12.299 |
| B | 59 | 7.136 | 3.210 | 5.688 | 12.432 |
| C | 60 | 7.118 | 3.132 | 5.923 | 12.237 |

Exploratory Friedman test on 59 matched groups: chi-square = 0.440678 (df = 2), p = 0.802247, Kendall's W = 0.003735. Pairwise two-sided Wilcoxon signed-rank comparisons all have Holm-adjusted p = 1. These findings do not establish equivalence. The original live experiment was performed on the documented Windows/CPU testbed, not in the offline Docker environment.

## Evidence archive

The full archive is prepared for publication as a release asset; this summary is not the complete archive.

- Expected asset filename: `CENG374_Measured_Evidence_Publication_Candidate.zip`
- Archive SHA-256: `66d6a577cfc3830fd45732f6d84c7119f6a04a354a550d43801b84dcc78772f3`
- Original manifest SHA-256: `a2987b30185e63d3a7b019d0aae7b03b65eaf449e54ae42b110190677fbeebbc`

The archive contains original exported records and the post-hoc runtime analysis script with dependency versions and results. It does not contain the private per-trial journals or operator execution report. The data archive's licensing terms are distinct from the software license.

After downloading and extracting the asset, install the dependencies in `analysis/requirements.txt` and run:

```sh
python analysis/runtime_analysis.py measured-v1-1 analysis/recomputed.json
```

No live inference is started by this script. Full independent audit-event reconstruction is outside the scope of the public export.
