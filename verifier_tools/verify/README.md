# Verifier of Binary Transparency for Pixel Factory Images

This repository contains code to read the transparency log for four logs:
  * [Pixel Factory Images Binary Transparency](https://developers.google.com/android/binary_transparency/pixel_overview).
  * [Google System APK Transparency](https://developers.google.com/android/binary_transparency/google1p/overview)
  * [Google Product Application Transparency](https://developers.google.com/android/binary_transparency/google_apk/overview)
  * [Android Mainline Modules Transparency](https://developers.google.com/android/binary_transparency/mainline_modules/log_details)

See the particular section for this tool:
  * [Pixel](https://developers.google.com/android/binary_transparency/pixel_verification#verifying-image-inclusion-inclusion-proof)
  * [Google System APKs](https://developers.google.com/android/binary_transparency/google1p/verification_details#verifying_package_inclusion_inclusion_proof)
  * [Google Product Application](https://developers.google.com/android/binary_transparency/google_apk/verification_details)
  * [Android Mainline Modules](https://developers.google.com/android/binary_transparency/mainline_modules/log_details)

## Files and Directories
* `cmd/verifier/`
  * Contains the binary to read any of the transparency logs. It is embedded with the public keys of the logs to verify log identity.
* `internal/`
  * Internal libraries for the verifier binary.

## Build
This module requires Go 1.26+. Install [here](https://go.dev/doc/install), and run `go build cmd/verifier/verifier.go`.

An executable named `verifier` should be produced upon successful build.

## Usage
The verifier uses the associated checkpoint (depending on the target log) and the log contents to check that your candidate binary is included in the transparency log, i.e. that it is published by Google. The tile directory for each supported log is listed below:
  * Pixel Transparency Log
    * `https://developers.google.com/android/binary_transparency/tile/`
  * Google System APK Transparency Log
    * `https://developers.google.com/android/binary_transparency/google1p/tile/` (old log)
    * `https://www.gstatic.com/android/binary_transparency/google1p/jwt/2026/01/tile/` (archived sharded log)
  * Google Product Application Transparency Log
    * `https://www.gstatic.com/android/binary_transparency/google1p/apk/2026/01/tile/` (old log)
    * `https://www.gstatic.com/android/binary_transparency/google1p/apk/2026/02/tile/` (latest Tessera-backed sharded log)
      * `https://www.gstatic.com/android/binary_transparency/google1p/apk/2026/02/tile/entries/` (for data leaves)
  * Android Mainline Modules Transparency Log
    * `https://www.gstatic.com/android/binary_transparency/mainline/2026/01/tile/` (old log)
    * `https://www.gstatic.com/android/binary_transparency/mainline/2026/02/tile/` (latest Tessera-backed sharded log)
      * `https://www.gstatic.com/android/binary_transparency/mainline/2026/02/tile/entries/` (for data leaves)

### Verification Mode

To verify that a candidate binary is included in a log:
```
$ ./verifier --payload_path=${PAYLOAD_PATH} --log_type=<log_type> [--cache_dir=<path>]
```
where `log_type` is one of the following:
  * `pixel` (for Pixel Factory Images)
  * `google_1p_code` (for Google System APKs)
  * `google_1p_apk` (for Google Product Applications)
  * `mainline_module` (for Android Mainline Modules)

### Batch Verification Mode

To verify many candidate binaries in one run:
```
$ ./verifier --payloads_path=${PAYLOADS_PATH} --log_type=<log_type> [--cache_dir=<path>]
```
The input is a [JSON Lines](https://jsonlines.org/) file with one payload per line:
```
{"payload": "<hash>\n<hash_description>\n<package_name>\n<package_version_code>\n"}
```
Each payload gets the same result as a separate `--payload_path` run, but each log's checkpoint is fetched, and its entries searched, only once for all of them. This is much faster than one run per payload, especially on a cold cache.

One JSON result per payload is written to stdout, as soon as it is known (so not necessarily in input order). `index` is the payload's 0-based record number in the input: the first `{"payload": ...}` record is `0`, the next `1`, and so on (blank lines do not count):
```
{"index":0,"verified":true,"log":"google_1p_apk (2026/02 Tessera)"}
{"index":2,"verified":false,"error":"inclusion check error in tlog.CheckRecord ..."}
{"index":3,"verified":false,"unchecked":true,"error":"could not search all logs: ..."}
{"index":1,"verified":false}
```
`error` is set if a payload was found in a log but its inclusion proof failed, or if one or more logs could not be read or verified. `unchecked: true` is set whenever a payload could not be conclusively checked (for example, an active log's checkpoint could not be read or signature-verified, an entry tile was unreadable, short, or empty, an info file could not be loaded, or a hash tile could not be fetched). A payload that was cleanly searched across all applicable logs and found in none has neither `log`, `unchecked`, nor `error`.

#### Exit Codes

| Exit Code | Meaning |
| --- | --- |
| `0` | Success: entries synced (`--fetch_entries`), payload verified (`--payload_path`), or all batch payloads cleanly checked (`--payloads_path`, whether or not verified). |
| `1` | General failure: payload cleanly not in any log (`--payload_path`), cryptographic Merkle proof mismatch, unreadable input, I/O error, or interrupted run. |
| `2` | Flag parse error or Go runtime panic. |
| `3` | Pinned checkpoint root mismatch on an archived shard (all three CLI modes). |
| `4` | Log data could not be read or verified (`--payload_path` and `--payloads_path`; in batch mode, all JSONL results are still written first with `"unchecked": true` on affected payloads). |

#### Pinned Checkpoints for Archived Shards

The four sealed ECDSA P-256 shards (`google_1p_apk (2026/01)`, `mainline_module (2026/01)`, `google_1p_code (2026/01)`, and `google_1p_code (legacy)`) have pinned tree sizes and root hashes compiled into `verifier`:
  * If a validly signed checkpoint fetched from an archived shard does not match its pinned tree size and root hash, `verifier` hard-fails immediately with exit code `3` (without emitting remaining payloads as not found). Note that on most real devices, packages absent from `2026/02` fall through to `2026/01`, so a `2026/01` pin mismatch aborts the batch run. Results already written to stdout remain valid, but payloads that were not yet resolved get no result.
  * During verification (`--payload_path` and `--payloads_path`), if an archived shard's live checkpoint cannot be read or signature-verified, `verifier` warns and falls back to the pinned root so inclusion proofs still verify against the pinned trust anchor. This fallback covers only an archived log's checkpoint, not its info files or any active log. When an active log's checkpoint cannot be read or signature-verified, or an entry tile, info file, or hash tile cannot be read or validated, affected payloads are reported with `"unchecked": true` and `"error"` and `verifier` exits with code `4` instead of reporting them as not found.

### Pre-fetching & Offline Cache Mode

To pre-fetch and locally cache all entry tiles or legacy info files up to the current checkpoint (without requiring a payload or running an inclusion proof):
```
$ ./verifier --log_type=<log_type> --fetch_entries [--concurrency=16] [--cache_dir=<path>]
```

For archived ECDSA P-256 shards, `--fetch_entries` verifies the fetched checkpoint against the pinned tree size and root hash and exits with code `3` on a pin mismatch (or code `1` if the checkpoint or entries are unreadable).

This enables:
  * **Fast, zero-network verifications:** Subsequent verification runs read directly from local cache without multiple HTTP round trips.
  * **Concurrent tile fetching:** Tessera entry tiles are fetched concurrently using bounded worker threads (configurable via `--concurrency`, defaulting to 16). Full tiles ($W=256$) are immutable and skipped on subsequent runs, making updates fast and incremental.
  * **Custom cache storage:** Pass `--cache_dir` (or `--cache-dir`) to specify a custom directory for the cache. Ideal for persistent CI/CD volumes, container pre-baking, or air-gapped/offline verification bundles.

### Flags

| Flag | Description | Default |
| --- | --- | --- |
| `--log_type`, `--log-type` | Target transparency log (`pixel`, `google_1p_code`, `google_1p_apk`, `mainline_module`). Required. | `""` |
| `--payload_path`, `--payload-path` | Path to the payload file describing the candidate binary. Required for verification mode. | `""` |
| `--payloads_path`, `--payloads-path` | Path to a JSON Lines file of payloads. Required for batch verification mode; cannot be combined with `--payload_path`. | `""` |
| `--fetch_entries`, `--fetch-entries` | Pre-fetch and cache all log entries locally up to the latest checkpoint. | `false` |
| `--concurrency` | Number of concurrent workers for fetching Tessera entry tiles. | `16` |
| `--cache_dir`, `--cache-dir` | Custom root directory for local cache. If unspecified, defaults to system cache. | OS user cache dir |

### Input
The verifier takes a `payload_path` and a `log_type` as input.

#### Pixel
Each Pixel Factory image corresponds to a [payload](https://developers.google.com/android/binary_transparency/pixel_overview#log_content) stored in the transparency log, the format of which is:
```
<build_fingerprint>\n<vbmeta_digest>\n
```
See [here](https://developers.google.com/android/binary_transparency/pixel_verification#construct-the-payload-for-verification) for a few methods detailing how to extract this payload from an image.

#### Google System APK
Each Google System APK corresponds to a [payload](https://developers.google.com/android/binary_transparency/google1p/overview#log_content) stored in the transparency log, the format of which is:
```
<hash>\n<hash_description>\n<package_name>\n<package_version_code>\n
```

Currently, `hash_description` is fixed as `SHA256(Signed Code Transparency JWT)`.
See [here](https://developers.google.com/android/binary_transparency/google1p/verification_details#construct_a_payload_for_verification) to find out how to construct this payload from a candidate APK.

#### Google Product Application
Each Google Product Application corresponds to a [payload](https://developers.google.com/android/binary_transparency/google_apk/overview#log_content) stored in the transparency log, the format of which is:
```
<hash>\n<hash_description>\n<package_name>\n<package_version_code>\n
```

The `hash_description` for Google Product Applications could either be `SHA256(APK)` or `SHA256(APEX)` depending on the file type.
See [here](https://developers.google.com/android/binary_transparency/google_apk/verification_details#construct_a_payload_for_verification) to find out how to construct this payload from a candidate APK.

#### Android Mainline Module
Each Android Mainline Module corresponds to a [payload](https://developers.google.com/android/binary_transparency/mainline_modules/overview#log_content) stored in the transparency log, the format of which is:
```
<hash>\n<hash_description>\n<package_name>\n<package_version_code>\n
```

See [here](https://developers.google.com/android/binary_transparency/google_apk/verification_details#construct_a_payload_for_verification) to find out how to construct this payload from a candidate module APK/APEX.

### Output
The output of the command is written to stdout:
  * `OK. inclusion check success!` if the candidate binary is included in the log.
  * `FAILURE` otherwise.