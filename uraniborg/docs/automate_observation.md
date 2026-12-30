# How to automate data extraction

## Prerequisites
Please follow the same prerequisites on [deploying hubble](deploying_hubble.md).

Additionally, you need to make sure that you have `Python 3.9` or above installed
on your system.

## Using the script
You will be able to find a number of Python 3 scripts in the `scripts/python`
directory.

In order to automate the data extraction process, which is covered by
[deploying hubble](deploying_hubble.md), you will be able to make use of the
`automate_observation.py` python script. Make sure that your test/target device
is connected via ADB, and issue the following command from your terminal:

`python3 automate_observation.py`

Upon successful execution, you should see messages like:
```
INFO:automate_observation.py:main(560): SUCCESS! Hubble was successfully deployed and executed on connected device ABCDEF012345.
INFO:automate_observation.py:main(561): Hubble output files can be found at: some/valid/path
```

If you see the final SUCCESS message, feel free to ignore earlier ERROR messages.
Those resulted from some files that cannot be extracted from device, but does not
affect the core files required for further analysis.

### Selecting Devices

By default, the script observes **every** device listed by `adb devices`, one
after another. To observe only specific devices, pass their serial numbers with
`-s`/`--serial`. The flag may be repeated, and devices are processed in the
order given:

```bash
python3 automate_observation.py --serial ABCDEF012345 --serial 9876543210FEDCBA
```

A requested serial that is not connected is not silently skipped: it is logged
as an error, reported as `FAILED` in the final summary, and makes the script
exit with code `1`. The remaining requested devices are still observed.

### Ignored Flag Combinations

Some flags only matter together with others. When a flag would be ignored, the
script logs a warning at startup and then runs as it otherwise would; the exit
code is not affected:

- `--check_preinstalled_only`, `--verifier_path`, `--no_prefetch`,
  `--cache_dir`, `--cache_prefetch_concurrency` and `--cache_prefetch_timeout`
  have no effect without `--perform_inclusion_proof_check`. The two integer
  flags only count as given when their value differs from the default.
- `--cache_prefetch_concurrency` and `--cache_prefetch_timeout` also have no
  effect with `--no_prefetch`, since they only tune pre-fetching.
  (`--cache_dir` is still used: verification reads the cache.)
- `--pull-all-apks` together with `--pull-preinstalled-apks-only` pulls only
  pre-installed APKs.

`--perform_inclusion_proof_check` without `--verifier_path` remains an error.

### Machine-Readable Progress (`--events`)

Log messages are meant for people and may change between versions. Wrappers
such as CI jobs or device-lab scripts should use `--events` instead: it writes
a stream of progress events as [JSON Lines](https://jsonlines.org/), one JSON
object per line, flushed as each event happens.

```bash
# Write events to a file (overwritten if it exists):
python3 automate_observation.py --events run.jsonl

# Or stream them on stdout:
python3 automate_observation.py --events - | my-wrapper
```

With `--events -`, stdout carries **only** events. Everything else that would
otherwise have gone to stdout is sent to stderr, including output from child
processes such as the verifier and the Xiaomi manual-install prompt. Logging
always goes to stderr. Without `--events`, nothing changes: log output, exit
codes and the results layout are the same. If the `--events` destination
cannot be opened, the script exits with code `1` before doing anything else.
If writing events fails partway through (for example, the reading process
exits), a warning is logged and the run continues without events.

#### Event schema (version 1)

Every event has these fields:

| Field | Meaning |
| :--- | :--- |
| `v` | Schema version, currently `1` |
| `ts` | UTC timestamp, ISO 8601 with milliseconds, e.g. `2026-01-02T03:04:05.678Z` |
| `type` | One of the event types below |

Optional fields are left out rather than set to `null`.

| `type` | Fields | When |
| :--- | :--- | :--- |
| `run_started` | `argv` (arguments, without the script name), `pid` | First event of every run |
| `step` | `step`, `state` (`started` / `finished` / `failed`), `device`\*, `duration_ms`\*\*, `message`\* | Around each phase (see below) |
| `step_progress` | `step`, `device`\*, `done`, `total` | Between a step's `started` and its `finished` / `failed`, for long steps (see [Step progress](#step-progress)) |
| `devices` | `devices` (list of `{serial, unauthorized, model?, product?, device?}`), `selected` (serials to observe), `missing` (requested via `--serial` but not connected) | Once, after listing devices |
| `device_started` | `device` | Before processing each selected device |
| `prompt` | `device`, `kind`, `message`, `expects_input` | The script is waiting for a person (see [Manual intervention](#manual-intervention)) |
| `prompt_resolved` | `device`, `kind`, `outcome` | The wait is over, however it ended |
| `device_finished` | `device`, `status`, `results_dir`\*, `error`\* | After each selected device, and once for each missing serial |
| `run_finished` | `exit_code`, `ok`, `summary`, `error`\* | Last event of a run that ends normally, exits early, raises, or is stopped by Ctrl-C or `SIGTERM` (see [End of stream](#end-of-stream)) |

\* only when relevant. \*\* only on `finished` / `failed`.

Both `error` fields are `{reason, message}`: `reason` is a stable code (see
[Error reasons](#error-reasons)) to match on, and `message` is human-readable
text that may change. Step `message` is free text.

**Steps.** Run-level steps have no `device` field and run in this order:
`build_hubble` (only without `-H`), `verify_hubble`, `check_adb`,
`start_adb_server`, `list_devices`. Per-device steps carry `device`:
`uninstall_previous` (only if Hubble was already installed), `install_hubble`,
`launch_hubble`, `wait_for_results`, `extract_results`, `extract_selinux`, and,
with `--perform_inclusion_proof_check`, `inclusion_proof_prefetch` (only when
pre-fetching is attempted) and `inclusion_proof_check`. A failed
`inclusion_proof_prefetch` is not fatal: verification falls back to fetching
entries on demand.

#### Step progress

Some steps take minutes. While they run, `step_progress` events report how far
they have got, e.g. to show "120 of 314 checked". Currently only
`inclusion_proof_check` reports progress: `done` is the number of APK splits
verified so far (found in the log or not) and `total` the number of splits to
verify (splits skipped for missing fields are not counted).

- Each event carries the same `step` and `device` as the step it belongs to,
  and appears only between that step's `started` and `finished` / `failed`.
- The first event has `done` = `0`, once verification starts. For
  `inclusion_proof_check`, that is after the package list has been read; if it
  cannot be read, the step fails without any `step_progress`.
- `done` only increases, and `total` stays the same within a step.
- Events are throttled: at most one every 2 seconds, plus the first one and the
  one where `done` reaches `total`, which is always sent. A step with nothing
  to verify sends a single event with `done` = `total` = `0`.
- A step that is stopped early (Ctrl-C, `SIGTERM`, an error) ends with
  `failed` without reaching `done` = `total`.

```json
{"v": 1, "ts": "2026-01-02T03:05:00.000Z", "type": "step", "step": "inclusion_proof_check", "state": "started", "device": "ABCDEF012345"}
{"v": 1, "ts": "2026-01-02T03:05:00.010Z", "type": "step_progress", "step": "inclusion_proof_check", "device": "ABCDEF012345", "done": 0, "total": 314}
{"v": 1, "ts": "2026-01-02T03:05:02.020Z", "type": "step_progress", "step": "inclusion_proof_check", "device": "ABCDEF012345", "done": 11, "total": 314}
...
{"v": 1, "ts": "2026-01-02T03:05:55.400Z", "type": "step_progress", "step": "inclusion_proof_check", "device": "ABCDEF012345", "done": 314, "total": 314}
{"v": 1, "ts": "2026-01-02T03:05:55.410Z", "type": "step", "step": "inclusion_proof_check", "state": "finished", "device": "ABCDEF012345", "duration_ms": 55410}
```

#### Manual intervention

Two situations need a person. Each is reported as a `prompt` event, and is
always followed by a matching `prompt_resolved` (same `device` and `kind`)
once the wait ends, whether it succeeded, failed or was interrupted.

| `kind` | When | `expects_input` | What to do |
| :--- | :--- | :--- | :--- |
| `xiaomi_manual_install` | During `install_hubble` on Xiaomi phones, where Hubble must be installed by hand | `true` | Install Hubble on the device, then write a newline to the script's stdin. If Hubble is still not installed, the script waits for another newline, without a new `prompt` |
| `adb_backup_confirm` | During `extract_results`, when results must be pulled with `adb backup` | `false` | Tap `Back up my data` on the device. Nothing is read from stdin |

`prompt_resolved.outcome` says how the wait ended:

| `outcome` | Meaning |
| :--- | :--- |
| `done` | Hubble is installed, or `adb backup` completed |
| `failed` | `adb backup` failed (the device then fails with `extract_failed`) |
| `stdin_closed` | stdin was closed while waiting for a newline |
| `interrupted` / `terminated` / `unexpected_error` | The wait was cut short by Ctrl-C, `SIGTERM` or an unhandled exception |

If stdin is closed while the script waits for a newline (for example, the
wrapper exits, or stdin is `/dev/null`), that device fails with reason
`stdin_closed` and the run moves on to the next device.

**Device status.** `device_finished.status` and `summary[serial].status` use the
same four outcomes as the final log summary:

| `status` | Meaning |
| :--- | :--- |
| `success` | Results collected, and the inclusion proof check (if requested) completed |
| `partial_check_incomplete` | Results collected, but the inclusion proof check could not complete (for example, the package list was missing or unreadable, the output could not be written, some splits could not be checked because log data could not be read or verified, or an archived log checkpoint failed its pinned-root check) |
| `partial_error` | Results collected, but an unexpected error occurred afterwards, or the run was stopped (`error.reason` is `interrupted` or `terminated`) |
| `failed` | No results collected (including unauthorized and not-connected devices, and devices stopped before results were collected) |

> [!IMPORTANT]
> `success` does **not** mean every APK was found in the transparency log. A
> completed check records a per-split `inclusion_proof_verified` result
> (`true`, `false`, or `null` with `inclusion_proof_error` when a split could
> not be checked) in `packages_with_inclusion_proof_signal.txt` (or
> `preinstalled_packages_with_inclusion_proof_signal.txt`) inside
> `results_dir`. Read that file to decide whether the APKs are in the log.

`results_dir` is present whenever results were collected, including both
`partial_*` outcomes.

**Run outcome.** `run_finished.summary` maps each serial, in the order it was
requested (or discovered, without `--serial`), to `{status, results_dir?}`.
If the run is stopped early (`interrupted`, `terminated` or
`unexpected_error`), `summary` lists only the devices that reached
`device_finished`; devices that had not been processed yet are absent.
`ok` is `true` only when `exit_code` is `0` **and** there is no `error`. Treat
`ok`, not `exit_code`, as the success signal: when the script stops before
processing any device (for example, no device is connected), it still exits
with code `0`, but `run_finished.error` explains why.

#### Error reasons

`run_finished.error.reason`:

| `reason` | Meaning |
| :--- | :--- |
| `unsupported_platform` | The host OS is not supported |
| `android_sdk_not_found` | Rebuilding Hubble (no `-H`) failed: Android SDK not found |
| `hubble_build_failed` | Rebuilding Hubble failed (Gradle or symlink error) |
| `invalid_hubble_apk` | The `-H` path is not an `.apk` |
| `adb_not_found` | `adb` is not installed |
| `adb_server_failed` | The adb server could not be started |
| `adb_devices_failed` | `adb devices` failed (without `--serial`) |
| `no_devices` | No device is connected (without `--serial`) |
| `unexpected_error` | An unhandled exception; `exit_code` is `1` |
| `interrupted` | Interrupted with Ctrl-C; `exit_code` is `130` |
| `terminated` | Stopped by `SIGTERM`; `exit_code` is `143` |

`device_finished.error.reason`:

| `reason` | Meaning | `status` |
| :--- | :--- | :--- |
| `not_connected` | Requested via `--serial` but not connected | `failed` |
| `unauthorized` | ADB is not authorized on the device | `failed` |
| `uninstall_failed` | A previous Hubble installation could not be removed | `failed` |
| `install_failed` | Hubble could not be installed | `failed` |
| `launch_failed` | Hubble could not be launched | `failed` |
| `no_results` | Hubble produced no results in time | `failed` |
| `extract_failed` | Results could not be pulled from the device | `failed` |
| `stdin_closed` | stdin was closed while waiting for a manual Hubble install | `failed` |
| `inclusion_proof_check_incomplete` | The inclusion proof check could not complete (missing/corrupt input, I/O error, or unchecked splits) | `partial_check_incomplete` |
| `pinned_root_mismatch` | An archived transparency log shard's checkpoint did not match its pinned root | `partial_check_incomplete` |
| `unexpected_error` | An unhandled exception while processing the device | `failed` or `partial_error` |
| `interrupted` | Ctrl-C while processing the device | `failed` or `partial_error` |
| `terminated` | `SIGTERM` while processing the device | `failed` or `partial_error` |

For the last three, `status` is `partial_error` if results had already been
collected, otherwise `failed`.

Example, for one device with inclusion proofs:

```json
{"v": 1, "ts": "2026-01-02T03:04:05.678Z", "type": "run_started", "argv": ["--events", "-", "--perform_inclusion_proof_check", "--verifier_path=/path/to/verifier"], "pid": 4242}
{"v": 1, "ts": "2026-01-02T03:04:05.690Z", "type": "step", "step": "verify_hubble", "state": "started"}
{"v": 1, "ts": "2026-01-02T03:04:05.691Z", "type": "step", "step": "verify_hubble", "state": "finished", "duration_ms": 1}
...
{"v": 1, "ts": "2026-01-02T03:04:06.100Z", "type": "devices", "devices": [{"serial": "ABCDEF012345", "unauthorized": false, "model": "Pixel_9"}], "selected": ["ABCDEF012345"], "missing": []}
{"v": 1, "ts": "2026-01-02T03:04:06.101Z", "type": "device_started", "device": "ABCDEF012345"}
{"v": 1, "ts": "2026-01-02T03:04:06.102Z", "type": "step", "step": "install_hubble", "state": "started", "device": "ABCDEF012345"}
...
{"v": 1, "ts": "2026-01-02T03:09:41.310Z", "type": "device_finished", "device": "ABCDEF012345", "status": "success", "results_dir": "/path/to/results/google/.../000"}
{"v": 1, "ts": "2026-01-02T03:09:41.312Z", "type": "run_finished", "exit_code": 0, "ok": true, "summary": {"ABCDEF012345": {"status": "success", "results_dir": "/path/to/results/google/.../000"}}}
```

#### End of stream

`run_finished` cannot be written if the process is killed with `SIGKILL`, the
Python interpreter crashes, or the host goes down. **A stream that ends without
`run_finished` means the run failed.** Do not infer success from the
`device_finished` events seen so far.

With `--events`, `SIGTERM` (how CI systems usually enforce timeouts and
cancellations) is caught so that `run_finished` can be written. The script then
still terminates by `SIGTERM`, so the parent process sees the same exit status
as before. Without `--events`, `SIGTERM` handling is unchanged.

#### Compatibility

The schema is a stable contract. New event types and new fields may be added
without changing `v`, so consumers should ignore types and fields they do not
recognize. Removing a field or changing what it means requires a new `v`.

## Performing Inclusion Proof Checks

You can automatically verify extracted package APK splits against Android Binary
Transparency logs by passing `--perform_inclusion_proof_check` along with the
path to the `verifier` executable:

```bash
python3 automate_observation.py \
  --perform_inclusion_proof_check \
  --verifier_path=/path/to/verifier
```

The results are written to `packages_with_inclusion_proof_signal.txt` (or
`preinstalled_packages_with_inclusion_proof_signal.txt` when
`--check_preinstalled_only` is specified) inside the device's results
directory. The top-level JSON includes `"schemaVersion": "1.0.0"` (independent
of Hubble's `schemaVersion` and `uraniborg/VERSION`), indicating the format
with `source`, `totalPackages`, tri-state `inclusion_proof_verified`, and
optional `inclusion_proof_error`. When `"schemaVersion"` is absent, treat the
file's schema as **unknown**: `false` may or may not include splits that could
not be checked (a file containing `null` or `inclusion_proof_error` uses the
tri-state format, whereas one without them could be either from before PR #43
or written on `main` between PR #43 and the addition of `"schemaVersion"`).
Each split records `"inclusion_proof_verified"` as:
* `true`: verified in a transparency log.
* `false`: all applicable logs were cleanly searched and the split was not
  found (or its Merkle proof failed in `tlog.CheckRecord`, in which case
  `"inclusion_proof_error"` is also recorded).
* `null`: the split could not be conclusively checked (for example, log data
  could not be read or verified, the verifier binary could not be run, or a
  per-split verifier crashed), with `"inclusion_proof_error"` describing why.

Note that `inclusion_proof_check.py` (when invoked standalone or in CI) exits
with code `0` whenever all splits are conclusively checked and the output JSON
is written—even if individual APK splits are absent from the log
(`"inclusion_proof_verified": false`)—and exits with code `1` on input errors,
execution or I/O errors (e.g. missing/corrupt `packages.txt`), unchecked splits
(partial results are still written with `null` on unchecked splits and a
summary error is logged), or a pinned checkpoint root mismatch on an archived
shard.

Be sure to rebuild the `verifier` binary (`go build -o verifier ./cmd/verifier`
in `verifier_tools/verify/`) so `--verifier_path` points to a build that
enforces the pinned checkpoints (exit code `3`) and reports unreadable or
unverifiable log data (exit code `4` and `"unchecked": true`). Detecting
unreadable log data requires a rebuilt `verifier`.

### Pre-fetching and Local Caching (Enabled by Default)
When `--perform_inclusion_proof_check` is specified, `automate_observation.py`
**automatically pre-fetches and caches transparency log entries locally** (using
`verifier --fetch_entries`) before verifying individual packages. This avoids
slow sequential HTTP downloads during per-package checks and reuses the local
cache across multiple connected devices.

You can customize caching and pre-fetching behavior with the following optional
flags:
* `--cache_prefetch_concurrency <N>`: Number of concurrent workers used when
  pre-fetching Tessera entry tiles (default: `16`).
* `--cache_prefetch_timeout <SECONDS>`: Timeout in seconds for the pre-fetching
  step (default: `600`). If pre-fetching exceeds this ceiling (e.g. on a cold
  cache over a slow or proxied link), it logs a warning and gracefully falls
  back to on-demand tile fetching during verification. Because cached tile
  writes are atomic, any tiles downloaded before the timeout are preserved in
  the local cache and reused.
* `--cache_dir <PATH>`: Custom root directory for the local cache (defaults to
  the system user cache directory).
* `--no_prefetch`: Disables pre-fetching log entries up front, falling back to
  on-demand fetching during individual package verifications.
* `--check_preinstalled_only`: Performs inclusion proof checks against
  `preinstalled_packages.txt` instead of `packages.txt`, writing results to
  `preinstalled_packages_with_inclusion_proof_signal.txt`.

### Batch Verification
All APK splits are verified by a single `verifier` run in batch mode
(`--payloads_path`, see the [verifier README](../../verifier_tools/verify/README.md)).
It fetches each log's checkpoint, and searches the log, once for all splits.
This keeps a cold cache (e.g. with `--no_prefetch`, or after pre-fetching
failed) from being filled by many verifiers downloading the same files at
once. Results are reported as the verifier finds them.

With a `verifier` built before batch mode existed, or for any splits a batch
run gives no result for (e.g. if it crashes), each split is verified by a
`verifier` run of its own instead, one at a time. That is much slower, so a
warning suggests rebuilding the `verifier`. The results file is the same
either way, including the order of packages and splits.

For archived ECDSA P-256 shards (such as `google_1p_apk (2026/01)`):
* If the archived shard's live checkpoint cannot be read during verification,
  `verifier` warns and falls back to its pinned root. This fallback covers only
  an archived log's checkpoint, not its info files or any active log. When an
  active log's checkpoint cannot be read or signature-verified, or an entry
  tile, info file, or hash tile cannot be read or validated, `verifier` exits
  with code `4`, Uraniborg records affected splits as `null` with
  `inclusion_proof_error`, logs a summary error, and exits with code `1`
  (`partial_check_incomplete`).
* If the archived shard's fetched checkpoint is validly signed but disagrees
  with its pinned root, `verifier` exits with code `3` and verification aborts
  immediately with exit code `1` (`pinned_root_mismatch` in `--events`) without
  falling back to per-split runs or writing `*_signal.txt` (and removes any
  stale `*_signal.txt` from an earlier standalone run). Because most real
  devices include packages absent from `2026/02` that fall through to `2026/01`,
  a `2026/01` pin mismatch blocks the inclusion proof check for nearly every
  device and discards `2026/02` results.

Log lines about individual splits (shown with `-D`) start with the package and
split they are about, e.g. `com.android.chrome [config.en]: ...`.

Ctrl-C stops the running verifier and starts no new ones. `SIGTERM` does the
same when `--events` is given (and always for `inclusion_proof_check.py`).
Without `--events`, `automate_observation.py` keeps the default `SIGTERM`
behaviour: the script exits at once, and a verifier that was already running
stops on its own: a per-split verifier after its split (about a second or
two), a batch verifier when it next tries to write a result.

### Pulling Pre-installed APKs Only
By default, `--pull-all-apks` downloads all packages listed in `packages.txt`.
You can pass `--pull-preinstalled-apks-only` to download only pre-installed
packages (from `preinstalled_packages.txt`):

```bash
python3 automate_observation.py --pull-preinstalled-apks-only
```

### Running Unit Tests
Unit tests for the inclusion proof check, pre-fetching, and multi-device
workflows are located in `scripts/python/tests/`. You can run them with
`pytest`:

```bash
pytest uraniborg/scripts/python/tests/
```
