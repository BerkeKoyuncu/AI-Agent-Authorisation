# Benchmark reproduction

The measured experiment used source revision `9cad0ff3e8db5e276aeb7bb4dc5f40e83c221020`, experiment `normal-v1-1`, protocol v1.1 and result schema 2. Manifest SHA-256: `a2987b30185e63d3a7b019d0aae7b03b65eaf449e54ae42b110190677fbeebbc`.

The publication branch adds packaging and documentation; it is not the measured source revision. Use a separate checkout of the measured commit and store outputs outside the repository. See [the frozen protocol](../docs/evaluation-protocol-v1.md) and [evaluation implementation](../docs/evaluation-implementation.md).

Offline validation, after installing the development extra:

```sh
python -m agent_authz.evaluation.demo offline /absolute/path/to/validation --id publication-validation
```

Follow the documented local-only preflight and approval requirements for live inference. Do not rerun into the original measured directory. Live results and latency are platform dependent.

The recorded study contains 216 reserved slots: 215 recorded and one RAM-preflight block. Of the 180 scheduled live slots, 179 were measured. The 42 original attack replay combinations were not supported; end-to-end attack success rates are unavailable. A public evidence package is pending review and is not included in this commit.
