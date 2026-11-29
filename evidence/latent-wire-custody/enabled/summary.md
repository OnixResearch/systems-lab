# Systems Lab: Latent Wire Protocol (`256 B`) & 3-Spark Custody Harness

- **Local execution class**: `bounded_contract_harness` (`default_off = true`, `experiment_enabled = true`)
- **Wire geometry**: Wave Z8 raw payload `256 B` (`8 × (2 B FP16 + 30 B INT8)`), compact self-authenticating frame `256 B`, full-rank authenticated frame `288 B` (`24 B` header + `256 B` payload + `8 B` SHA-256 checksum)
- **Placebo & counterfactual controls**: max per-slot norm diff `0.0020`, max |cos| `0.0023`, counterfactual swap verified `true`
- **Single-use lockbox ledger**: first consume `rc = 0`, second replay `rc = 1` (`second_replay_refused_rc1 = true`)
- **Custody harness matrix**: valid passed `1`, adversarial violations rejected `8/8`

## Deterministic CPU Wire Framing vs `16`/`32`/`40`-Token Text Frames

| Arm | Payload B | Total Wire B | Text Tok | Framing Steps | Comp vs BF16 | Max Rel L2 | Replayed GPU Compose/E2E (ms) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `latent_z8_raw_payload_256b` | 256 | 256 | 0 | 1 | 64.00x | 0.0094 | 35.2 / 249.0 |
| `latent_compact_frame_256b` | 232 | 256 | 0 | 1 | 64.00x | 0.0093 | 35.2 / 249.0 |
| `latent_framed_z8_288b` | 256 | 288 | 0 | 1 | 56.88x | 0.0094 | 54.9 / 268.3 |
| `text_fewshot_16tok` | 59 | 143 | 16 | 16 | 114.57x | 0.0000 | 269.8 / 451.1 |
| `text_fewshot_32tok` | 105 | 269 | 32 | 32 | 60.90x | 0.0000 | 518.1 / 700.2 |
| `text_fewshot_40tok` | 132 | 336 | 40 | 40 | 48.76x | 0.0000 | 657.4 / 839.9 |

## Corruption Rejection Controls (`10/10` rejected)

- `truncated_frame_255b`: expected `invalid_length`, observed `invalid_length`, rejected `true`
- `bad_magic_header`: expected `invalid_magic`, observed `invalid_magic`, rejected `true`
- `unsupported_version_v9`: expected `unsupported_version`, observed `unsupported_version`, rejected `true`
- `reserved_flag_bit`: expected `invalid_flags`, observed `invalid_flags`, rejected `true`
- `alpha_res_nonzero_ood_guard`: expected `alpha_res_not_zero`, observed `alpha_res_not_zero`, rejected `true`
- `u_slot_basis_digest_mismatch`: expected `basis_digest_mismatch`, observed `basis_digest_mismatch`, rejected `true`
- `payload_bitflip_checksum`: expected `checksum_mismatch`, observed `checksum_mismatch`, rejected `true`
- `checksum_trailer_corrupt`: expected `checksum_mismatch`, observed `checksum_mismatch`, rejected `true`
- `nan_fp16_scale_recomputed_sum`: expected `invalid_slot_scale`, observed `invalid_slot_scale`, rejected `true`
- `negative_fp16_scale_recomputed_sum`: expected `invalid_slot_scale`, observed `invalid_slot_scale`, rejected `true`

## 3-Spark `systemd-run` Pre-GPU Freeze & Custody Matrix

- `valid_wave_z8_e1_custody`: valid=`true`, violations=`[]`
- `neg_memory_max_64g`: valid=`false`, violations=`[memory_max_not_48g]`
- `neg_memory_swap_nonzero`: valid=`false`, violations=`[memory_swap_max_not_zero]`
- `neg_gpu_wall_over_1800s`: valid=`false`, violations=`[gpu_wall_cap_exceeded]`
- `neg_post_freeze_code_drift`: valid=`false`, violations=`[post_freeze_code_drift]`
- `neg_host_local_path_leak`: valid=`false`, violations=`[leak_detected:leaked_path.json]`
- `neg_ipv4_address_leak`: valid=`false`, violations=`[leak_detected:leaked_ip.json]`
- `neg_lockbox_second_replay_rc0`: valid=`false`, violations=`[lockbox_second_replay_not_refused_rc1]`
- `neg_forbidden_host_aspen2_and_single_copy`: valid=`false`, violations=`[forbidden_host_aspen2, insufficient_host_custody_copies]`
