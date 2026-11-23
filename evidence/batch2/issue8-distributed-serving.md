# Issue #8: Replicated vs ggml RPC & Tensor-Parallel Serving Comparison

- **Local execution class**: `bounded_contract_harness`
- **Live Spark/RDMA/NCCL runtimes**: `unavailable_external_runtime` (zero invented `tok/s`)
- **RDMA proof gate**: unverified RDMA label rejected = `true`; untrusted network rejected = `true`

## Matched Same-Model Cohort (`Qwen3.8-27B` pinned profile)

| Arm | Nodes | Transport | Accepted/Planned | Failed | Rejected | Unfinished | Synthetic ticks | Class |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `single-host-baseline` | 1 | `local_single_host` | 11/12 | 1 | 0 | 0 | 36 | `bounded_contract_harness` |
| `independent-replicas-2x` | 2 | `local_single_host` | 12/12 | 0 | 0 | 0 | 20 | `bounded_contract_harness` |
| `ggml-rpc-tcp` | 2 | `tcp` | 10/12 | 1 | 1 | 0 | 44 | `bounded_contract_harness` |
| `ggml-rpc-rdma-requested-fallback-tcp` | 2 | `tcp_fallback_from_rdma` | 10/12 | 2 | 0 | 0 | 44 | `bounded_contract_harness` |
| `tensor-parallel-2-nccl-contract` | 2 | `unsupported` | 0/12 | 0 | 0 | 12 | 0 | `unavailable_external_runtime` |

## Optional Separate `Qwen3.8-2.4T-A95B` Capacity Feasibility Stage

| Case | Stored bytes | Required RAM bytes | Nominal sum bytes | Usable weight sum bytes | Stage |
| --- | --- | --- | --- | --- | --- |
| `qwen3.8-2.4t-3x-spark-only` | 426275504128 | 483183820800 | 412316860416 | 309237645312 | `calculated_feasibility_no_go` |
| `qwen3.8-2.4t-3x-spark-plus-2x-strix` | 426275504128 | 483183820800 | 687194767360 | 515396075520 | `calculated_feasibility_no_go` |

## NVIDIA Spark Engine Preflight (`TP2 Edge-LLM` vs `TP3 Hyperflare`)

| Cohort | Nodes | NixOS qualified | Shared model | Supported | Notes |
| --- | --- | --- | --- | --- | --- |
| `tensorrt-edge-llm-tp2` | 2 | false | false | false | upstream Edge-LLM TP unsupported feature: speculative_decoding; upstream Edge-LLM TP unsupported feature: context_reuse; DGX Spark vendor stack smoke does not qualify NixOS deployment; no shared supported model across arms; report separate feasibility cohorts rather than engine-speed ranking |
| `hyperflare-inference-tp3` | 3 | false | false | false | DGX Spark vendor stack smoke does not qualify NixOS deployment; no shared supported model across arms; report separate feasibility cohorts rather than engine-speed ranking |
| `tensorrt-edge-llm-tp2-basic-qualified-control` | 2 | true | true | true | preflight passed |

## Two-Spark Topology vs Attention 4-Bit Quantization Isolation Matrix

| Row | Changed factor | Nodes | Attention quant | Topology | 1M claimed | Class |
| --- | --- | --- | --- | --- | --- | --- |
| `single-spark-baseline` | `baseline_1x_spark_full_attn` | 1 | `bf16-attention-baseline` | `single-spark` | false | `unavailable_external_runtime` |
| `two-spark-independent-replicas` | `topology_2x_independent_replicas` | 2 | `bf16-attention-baseline` | `two-independent-replicas` | false | `unavailable_external_runtime` |
| `two-spark-layer-split-pipeline` | `topology_layer_split_pipeline_2x` | 2 | `bf16-attention-baseline` | `layer-split-pipeline-2` | false | `unavailable_external_runtime` |
| `two-spark-tp2-nccl` | `topology_tensor_parallel_2` | 2 | `bf16-attention-baseline` | `tensor-parallel-2-nccl` | false | `unavailable_external_runtime` |
| `single-spark-attn-4bit-quant-only` | `quantization_only_4bit_attention_isolated` | 1 | `4bit-attention-only` | `single-spark` | false | `unavailable_external_runtime` |
