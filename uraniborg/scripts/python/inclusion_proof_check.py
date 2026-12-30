#!/usr/bin/python3
# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#    http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#

"""Performs inclusion proof check against packages in packages.txt or preinstalled_packages.txt."""

import argparse
import contextlib
import json
import logging
import os
import subprocess
import sys
import tempfile
from typing import Callable, NamedTuple, Optional, Tuple

import termination

OUTPUT_FILENAME = 'packages_with_inclusion_proof_signal.txt'
PREINSTALLED_OUTPUT_FILENAME = (
    'preinstalled_packages_with_inclusion_proof_signal.txt'
)
# Format/contract version of *_with_inclusion_proof_signal.txt. Independent of
# Hubble's schemaVersion and uraniborg/VERSION. Schema 1.0.0 includes `source`,
# `totalPackages`, tri-state `inclusion_proof_verified` (true/false/null), and
# optional `inclusion_proof_error`. When `schemaVersion` is absent, the format
# is unknown: `false` may or may not include splits that could not be checked
# (a file containing `null` or `inclusion_proof_error` uses the tri-state
# format, while one without them could be either pre-PR #43 or written on
# `main` before this field was added).
SIGNAL_SCHEMA_VERSION = '1.0.0'
# progress(done, total); see perform_inclusion_proof_check().
ProgressCallback = Callable[[int, int], None]
DEFAULT_PREFETCH_CONCURRENCY = 16
DEFAULT_PREFETCH_TIMEOUT = 600
# What a verifier without batch mode prints (Go's flag package, exit code 2)
# when given --payloads_path. Exit code 2 alone is not enough: a Go panic
# exits with 2 too.
_BATCH_UNSUPPORTED_EXIT_CODE = 2
_BATCH_UNSUPPORTED_MESSAGE = "flag provided but not defined: -payloads_path"

# Process exit codes and messages defined in
# verifier_tools/verify/cmd/verifier/verifier.go; keep both files in sync.
_PINNED_ROOT_MISMATCH_EXIT_CODE = 3
_LOG_UNREADABLE_EXIT_CODE = 4
# Fallback stderr substring for compatibility with PR #42 verifier binaries
# that exited 1 on pinned-root mismatch.
_PINNED_ROOT_MISMATCH_MESSAGE = "pinned checkpoint root mismatch"
_NOT_IN_LOG_MESSAGE = "FAILURE: payload not verified in any log"
_CHECK_RECORD_ERROR_MESSAGE = "inclusion check error in tlog.CheckRecord"
_MAX_SUMMARY_ERROR_CAUSES = 3


class PinnedRootMismatchError(RuntimeError):
  """Raised when an archived log checkpoint fails its pinned-root check."""


def _is_pin_mismatch(returncode: Optional[int], stderr: str) -> bool:
  """Returns True if a verifier exit signals a pinned checkpoint mismatch."""
  return returncode == _PINNED_ROOT_MISMATCH_EXIT_CODE or (
      bool(returncode) and _PINNED_ROOT_MISMATCH_MESSAGE in stderr)


def _strip_slog_prefix(line: str) -> str:
  """Strips leading Go slog timestamp/level prefix before 'FAILURE:' if present."""
  line = line.strip()
  idx = line.find("FAILURE:")
  if idx != -1:
    return line[idx:]
  return line


def _extract_error_line(stderr: str, needle: str) -> str:
  """Returns the stderr line containing needle without leading log timestamps."""
  for line in stderr.splitlines():
    if needle in line:
      return _strip_slog_prefix(line)
  return stderr.strip()


def _summarize_stderr_error(stderr: str, fallback: str) -> str:
  """Extracts a concise, timestamp-free one-line error from verifier stderr."""
  lines = [line.strip() for line in stderr.splitlines() if line.strip()]
  for line in lines:
    if "FAILURE:" in line:
      return _strip_slog_prefix(line)
  for line in lines:
    if line.startswith(("panic:", "fatal error:")):
      return line
  if lines:
    return lines[-1]
  return fallback


def _format_unchecked_causes(causes: list) -> str:
  """Formats distinct unchecked causes, capping at _MAX_SUMMARY_ERROR_CAUSES."""
  unique = list(dict.fromkeys(c for c in causes if c))
  if not unique:
    return "unknown verifier error"
  if len(unique) <= _MAX_SUMMARY_ERROR_CAUSES:
    return "; ".join(unique)
  remaining = len(unique) - _MAX_SUMMARY_ERROR_CAUSES
  return "{}; and {} more".format(
      "; ".join(unique[:_MAX_SUMMARY_ERROR_CAUSES]), remaining)


class _SplitJob(NamedTuple):
  """One APK split to verify."""
  split: dict  # The split's entry in the package list; receives the result.
  payload: str
  label: str  # Names the package and split in log lines.


def _split_label(package_name: str, split: dict, index: int,
                 split_count: int) -> str:
  """Describes a split for log lines, e.g. 'com.android.chrome [chrome]'."""
  split_name = split.get("name")
  if not split_name:
    split_name = "split {}".format(index) if split_count > 1 else "base"
  return "{} [{}]".format(package_name, split_name)


def prefetch_log_entries(verifier_executable: str,
                         logger: logging.Logger,
                         cache_dir: Optional[str] = None,
                         concurrency: int = DEFAULT_PREFETCH_CONCURRENCY,
                         timeout: int = DEFAULT_PREFETCH_TIMEOUT) -> bool:
  """Pre-fetches and locally caches transparency log entries up to checkpoint.

  Args:
    verifier_executable: path to verifier tool.
    logger: logger instance.
    cache_dir: optional custom root directory for local cache.
    concurrency: number of concurrent worker threads for fetching Tessera tiles.
    timeout: maximum time in seconds to wait for pre-fetching before timing out.

  Returns:
    True if pre-fetching succeeded, False otherwise.
  """
  try:
    cmd = [
        verifier_executable,
        "--log_type=google_1p_apk",
        "--fetch_entries",
        f"--concurrency={concurrency}",
    ]
    if cache_dir:
      cmd.append(f"--cache_dir={cache_dir}")

    logger.info("Pre-fetching transparency log entries (concurrency=%d)...",
                concurrency)
    logger.debug("Running verifier prefetch: %s", " ".join(cmd))
    result = subprocess.run(cmd, check=False, timeout=timeout)
    if result.returncode == 0:
      logger.info("Successfully pre-fetched and cached log entries.")
      return True
    elif result.returncode == _PINNED_ROOT_MISMATCH_EXIT_CODE:
      logger.error(
          "Pre-fetching log entries failed due to a pinned checkpoint root "
          "mismatch (exit code %d). Continuing to verification; verification "
          "will abort if the archived shard is consulted.",
          result.returncode)
      return False
    else:
      logger.warning(
          "Pre-fetching log entries exited with code %d. "
          "Falling back to on-demand tile fetching during verification.",
          result.returncode)
      return False
  except subprocess.TimeoutExpired:
    logger.warning(
        "Pre-fetching log entries timed out after %d seconds. "
        "Falling back to on-demand tile fetching during verification.",
        timeout)
    return False
  except FileNotFoundError:
    logger.error("`%s` command not found.", verifier_executable)
    return False
  except Exception as e:
    logger.warning("Error pre-fetching log entries: %s. Continuing...", e)
    return False


def _run_verifier_result(
    verifier_executable: str, payload_path: str,
    logger: logging.Logger,
    cache_dir: Optional[str] = None,
    label: Optional[str] = None) -> Tuple[Optional[bool], Optional[str]]:
  """Runs verifier for one payload and returns (verified, error).

  verified is:
    - True: inclusion proof succeeded.
    - False: verifier explicitly reported the payload is not in any log (error
      is None), or its cryptographic inclusion proof failed in tlog.CheckRecord
      (error holds the diagnostic line).
    - None: the split could not be conclusively checked (log data could not be
      read or verified, verifier crashed, or verifier could not be run); error
      describes the cause.

  Raises:
    PinnedRootMismatchError: if the verifier exited because an archived
      transparency log checkpoint did not match its pinned root.
  """
  what = label or payload_path
  try:
    cmd = [verifier_executable, f"--payload_path={payload_path}",
           "--log_type=google_1p_apk"]
    if cache_dir:
      cmd.append(f"--cache_dir={cache_dir}")
    with open(payload_path, "r") as f_in:
      payload = f_in.read()
      logger.debug("%s: payload content: %s", what, payload)
    logger.debug("%s: Running verifier: %s", what, " ".join(cmd))
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          text=True) as process:
      try:
        stdout, stderr = process.communicate()
      except BaseException:
        _kill(process)
        raise
    logger.debug("%s: Verifier stdout: %s", what, stdout)
    logger.debug("%s: Verifier stderr: %s", what, stderr)
    if _is_pin_mismatch(process.returncode, stderr):
      detail = (
          _extract_error_line(stderr, _PINNED_ROOT_MISMATCH_MESSAGE)
          or f"verifier exited with code {process.returncode}")
      raise PinnedRootMismatchError(detail)
    if ("OK. inclusion check success!" in stdout or
        "OK. inclusion check success!" in stderr):
      logger.debug("%s: Verifier check passed.", what)
      return True, None
    if process.returncode == 1 and _NOT_IN_LOG_MESSAGE in stderr:
      logger.debug("%s: Verifier check failed.", what)
      return False, None
    if process.returncode == 1 and _CHECK_RECORD_ERROR_MESSAGE in stderr:
      detail = _extract_error_line(stderr, _CHECK_RECORD_ERROR_MESSAGE)
      logger.warning("%s: Inclusion proof failed: %s", what, detail)
      return False, detail
    reason = _summarize_stderr_error(
        stderr, f"verifier exited with code {process.returncode}")
    logger.debug("%s: Verifier could not check split: %s", what, reason)
    return None, reason
  except PinnedRootMismatchError:
    raise
  except FileNotFoundError as e:
    logger.error("%s: `%s` command not found.", what, verifier_executable)
    return None, f"cannot run verifier `{verifier_executable}`: {e}"
  except Exception as e:
    logger.error("%s: Error running verifier: %s", what, e)
    return None, str(e)


def run_verifier(verifier_executable: str, payload_path: str,
                 logger: logging.Logger,
                 cache_dir: Optional[str] = None,
                 label: Optional[str] = None) -> bool:
  """Runs verifier tool and returns True if inclusion proof is successful.

  If interrupted (KeyboardInterrupt, or an exception raised by a signal
  handler), the verifier is killed and the exception propagates.

  Args:
    verifier_executable: path to verifier tool.
    payload_path: path to the payload file to verify.
    logger: logger instance.
    cache_dir: optional custom root directory for local cache.
    label: names the package and split in log lines. Defaults to
           payload_path.

  Returns:
    True if the inclusion proof succeeded; False if it failed, could not be
    checked, or the verifier could not be run.

  Raises:
    PinnedRootMismatchError: if the verifier exited because an archived
      transparency log checkpoint did not match its pinned root.
  """
  verified, _ = _run_verifier_result(
      verifier_executable,
      payload_path,
      logger,
      cache_dir=cache_dir,
      label=label)
  return verified is True


def _kill(process: subprocess.Popen) -> None:
  """Kills and reaps a verifier.

  Popen's context manager does not wait for the process after a
  KeyboardInterrupt, so wait here to not leave a zombie behind.
  """
  process.kill()
  process.wait()


def _verify_split(
    job: _SplitJob, verifier_executable: str,
    logger: logging.Logger,
    cache_dir: Optional[str]) -> Tuple[Optional[bool], Optional[str]]:
  """Verifies one split with a verifier run of its own."""
  temp_payload_path = ""
  try:
    with tempfile.NamedTemporaryFile(mode="w", delete=False,
                                     suffix=".txt") as fp:
      fp.write(job.payload)
      temp_payload_path = fp.name

    return _run_verifier_result(
        verifier_executable,
        temp_payload_path,
        logger,
        cache_dir=cache_dir,
        label=job.label)
  except PinnedRootMismatchError:
    raise
  except OSError as e:
    logger.error("%s: Error preparing payload file: %s", job.label, e)
    return None, str(e)
  finally:
    if temp_payload_path and os.path.exists(temp_payload_path):
      os.remove(temp_payload_path)


def _write_payloads_file(jobs: list) -> str:
  """Writes the jobs' payloads to a new JSON Lines file; returns its path."""
  fd, path = tempfile.mkstemp(suffix=".jsonl")
  try:
    with os.fdopen(fd, "w") as fp:
      for job in jobs:
        fp.write(json.dumps({"payload": job.payload}) + "\n")
  except BaseException:
    os.remove(path)
    raise
  return path


def _verify_splits_batch(
    jobs: list, verifier_executable: str,
    logger: logging.Logger, cache_dir: Optional[str],
    report: Callable[[_SplitJob, Optional[bool], Optional[str]], None]) -> list:
  """Verifies jobs with a single verifier run in batch mode (--payloads_path).

  One run fetches each log's checkpoint and searches its entries once for
  all splits, instead of once per split. Calls report(job, verified, error) as
  each result arrives. If interrupted, the verifier is killed and the exception
  propagates.

  Returns:
    The jobs that got no result, in their original order: all of them if the
    verifier does not support batch mode or could not be run, and the rest
    if it stopped early or printed malformed results. Empty if the verifier
    executable is missing or not executable, or exited with
    _LOG_UNREADABLE_EXIT_CODE: then remaining jobs are reported as unchecked
    (None), since running per split would fail the same way.

  Raises:
    PinnedRootMismatchError: if the batch verifier exited because an archived
      transparency log checkpoint did not match its pinned root.
  """
  reported = set()
  returncode = None
  with contextlib.ExitStack() as cleanup:
    try:
      payloads_path = _write_payloads_file(jobs)
      cleanup.callback(os.remove, payloads_path)
      # stderr (the verifier's log) goes to a file, so that it cannot fill a
      # pipe and block the verifier while stdout is read here.
      stderr_file = cleanup.enter_context(tempfile.TemporaryFile(mode="w+"))
    except OSError as e:
      logger.warning("Could not prepare batch verification: %s", e)
      return list(jobs)

    cmd = [verifier_executable, f"--payloads_path={payloads_path}",
           "--log_type=google_1p_apk"]
    if cache_dir:
      cmd.append(f"--cache_dir={cache_dir}")
    logger.debug("Running verifier in batch mode: %s", " ".join(cmd))
    try:
      process = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                 stderr=stderr_file, text=True)
    except (FileNotFoundError, PermissionError) as e:
      # E.g. a wrong --verifier_path. Running it once per split would fail
      # the same way for each, so mark every split as unchecked now.
      reason = f"cannot run verifier `{verifier_executable}`: {e}"
      logger.error("Cannot run verifier `%s`: %s. Marking %d split(s) as "
                   "unchecked.", verifier_executable, e, len(jobs))
      for job in jobs:
        report(job, None, reason)
      return []
    except OSError as e:
      logger.warning("Could not run verifier in batch mode: %s", e)
      return list(jobs)

    with process:
      try:
        # Results are read as they arrive. In the main thread, signals
        # interrupt this blocking read.
        for line in process.stdout:
          if not line.strip():
            continue
          try:
            result = json.loads(line)
            index, verified = result["index"], result["verified"]
            unchecked = result.get("unchecked", False)
          except (ValueError, KeyError, TypeError):
            logger.warning("Ignoring malformed verifier result: %r", line)
            continue
          if (type(index) is not int or not 0 <= index < len(jobs) or
              index in reported or type(verified) is not bool or
              type(unchecked) is not bool):
            logger.warning("Ignoring unexpected verifier result: %r", line)
            continue
          reported.add(index)
          job = jobs[index]
          error = result.get("error") or None
          if unchecked:
            reason = error or "could not check inclusion proof"
            logger.debug("%s: Verifier could not check split: %s", job.label,
                         reason)
            report(job, None, reason)
          else:
            if error:
              logger.warning("%s: Inclusion proof failed: %s", job.label, error)
            logger.debug("%s: Verifier check %s.", job.label,
                         "passed" if verified else "failed")
            report(job, verified, error)
        returncode = process.wait()
      except BaseException:
        # E.g. Ctrl-C: do not leave the verifier behind.
        _kill(process)
        raise
    stderr_file.seek(0)
    stderr = stderr_file.read()

  logger.debug("Batch verifier stderr: %s", stderr)
  if _is_pin_mismatch(returncode, stderr):
    detail = (
        _extract_error_line(stderr, _PINNED_ROOT_MISMATCH_MESSAGE)
        or f"verifier exited with code {returncode}")
    raise PinnedRootMismatchError(detail)
  remaining = [job for i, job in enumerate(jobs) if i not in reported]
  if returncode == _LOG_UNREADABLE_EXIT_CODE:
    if remaining:
      reason = _summarize_stderr_error(
          stderr, "verifier could not read or verify log data")
      for job in remaining:
        report(job, None, reason)
    return []
  if (returncode == _BATCH_UNSUPPORTED_EXIT_CODE and not reported and
      _BATCH_UNSUPPORTED_MESSAGE in stderr):
    # An older verifier, which rejects the unknown --payloads_path flag.
    logger.warning("Verifier does not support batch mode; verifying %d "
                   "split(s) one at a time, which is slow. Rebuild the "
                   "verifier for faster checks.", len(jobs))
  elif remaining and returncode is not None:
    logger.warning("Batch verifier exited with code %d after %d of %d "
                   "results; verifying the remaining %d split(s) one at a "
                   "time.", returncode, len(reported), len(jobs),
                   len(remaining))
  return remaining


def _verify_splits(jobs: list, verifier_executable: str,
                   logger: logging.Logger, cache_dir: Optional[str],
                   progress: Optional[ProgressCallback] = None) -> None:
  """Verifies jobs, preferably with one batch-mode verifier run.

  Splits that the batch run gives no result for (e.g. with a verifier that
  does not support batch mode) are then verified one at a time, with a
  verifier run each.

  Stores each result as job.split["inclusion_proof_verified"] (True, False, or
  None when unchecked), and sets job.split["inclusion_proof_error"] when an
  error or unchecked reason is present.

  If interrupted (KeyboardInterrupt, or an exception raised by a SIGTERM
  handler), the running verifier is killed, no more are started, and the
  exception propagates.

  Raises:
    PinnedRootMismatchError: if the verifier aborted because an archived
      transparency log checkpoint did not match its pinned root.
  """
  total = len(jobs)
  done_count = 0

  def report(job: _SplitJob, verified: Optional[bool],
             error: Optional[str] = None) -> None:
    nonlocal done_count
    job.split["inclusion_proof_verified"] = verified
    if error:
      job.split["inclusion_proof_error"] = error
    done_count += 1
    if progress is not None:
      progress(done_count, total)

  try:
    if progress is not None:
      progress(0, total)
    remaining = jobs
    if jobs:
      remaining = _verify_splits_batch(jobs, verifier_executable, logger,
                                       cache_dir, report)
    for job in remaining:
      verified, error = _verify_split(
          job, verifier_executable, logger, cache_dir)
      report(job, verified, error)
  except (KeyboardInterrupt, termination.Terminated):
    logger.warning("Inclusion proof check interrupted after %d of %d "
                   "split(s).", done_count, total)
    raise


def perform_inclusion_proof_check(
    verifier_executable: str,
    packages_file_path: str,
    logger: logging.Logger,
    cache_dir: Optional[str] = None,
    concurrency: int = DEFAULT_PREFETCH_CONCURRENCY,
    timeout: int = DEFAULT_PREFETCH_TIMEOUT,
    prefetch: bool = True,
    preinstalled_only: Optional[bool] = None,
    progress: Optional[ProgressCallback] = None,
    raise_on_pin_mismatch: bool = False) -> bool:
  """Reads packages.txt or preinstalled_packages.txt and performs inclusion proof check.

  By default, pre-fetches and locally caches transparency log entries before
  verifying individual package splits. Writes results to file defined in
  OUTPUT_FILENAME in the same directory as packages_file_path.

  Args:
    verifier_executable: path to verifier tool.
    packages_file_path: path to packages.txt or preinstalled_packages.txt.
    logger: logger instance.
    cache_dir: optional custom root directory for local cache.
    concurrency: number of concurrent workers for fetching Tessera entry tiles.
    timeout: maximum time in seconds to wait for pre-fetching before timing out.
    prefetch: whether to pre-fetch log entries before verifying packages.
    preinstalled_only: whether the input file is preinstalled_packages.txt
                       (expects 'preinstalledPackages' key). If None, inferred
                       from packages_file_path basename.
    progress: optional callback, called in the calling thread as
              progress(done, total): once with done=0 when verification
              starts (after the input was read and pre-fetching, if any,
              is over), then after each split is verified. total is the
              number of splits to verify; skipped splits are not counted.
              Not called if the input file cannot be read. Calls are not
              throttled.

    raise_on_pin_mismatch: if True, re-raises PinnedRootMismatchError after
                           logging and removing any stale results file, instead
                           of returning False.

  Returns:
    True if the input file was valid, all splits were conclusively checked, and
    inclusion proof results were successfully written to disk; False on input
    errors, I/O errors, unchecked splits (recorded as null in the output file),
    or a pinned checkpoint root mismatch (in which case any pre-existing
    results file at the target output path is removed).
  """
  if not os.path.isfile(packages_file_path):
    logger.error("%s not found at %s", os.path.basename(packages_file_path),
                 packages_file_path)
    return False

  logger.info("Performing inclusion proof check...")
  try:
    with open(packages_file_path, "r") as f_in:
      packages_json = json.load(f_in)
  except json.JSONDecodeError as e:
    logger.error("Failed to parse %s: %s", packages_file_path, e)
    return False

  if preinstalled_only is None:
    preinstalled_only = (
        os.path.basename(packages_file_path) == "preinstalled_packages.txt"
    )
  expected_key = "preinstalledPackages" if preinstalled_only else "packages"
  packages_list = packages_json.get(expected_key)
  if not isinstance(packages_list, list):
    logger.error(
        "No valid '%s' list found in %s",
        expected_key,
        packages_file_path)
    return False

  if prefetch and packages_list:
    prefetch_log_entries(
        verifier_executable,
        logger,
        cache_dir=cache_dir,
        concurrency=concurrency,
        timeout=timeout)

  # Collect the splits to verify first, then verify them (in one batch run
  # if possible). Each job refers to its split's own dict, so the output
  # keeps the input's package and split order.
  jobs = []
  for package in packages_list:
    if "name" not in package or "versionCode" not in package:
      logger.warning("Skipping package due to missing fields: %s",
                     package.get("name", "N/A"))
      continue

    package_name = package["name"]
    version_code = package["versionCode"]
    logger.debug("Processing package: %s version: %s", package_name,
                 version_code)

    if ("splits" not in package or not package["splits"]) and "hash" in package:
      package["splits"] = [{}]
    elif "splits" not in package or not package["splits"]:
      logger.warning("No splits or package hash found for %s, skipping.",
                     package_name)
      continue

    splits = package["splits"]
    for index, split in enumerate(splits):
      split_hash = ""
      if "hash" in split:
        split_hash = split["hash"]
      elif "hash" in package:
        split_hash = package["hash"]
      else:
        logger.warning("Split in package %s missing 'hash', skipping.",
                       package_name)
        continue

      if "hash" not in split:
        split["hash"] = split_hash

      payload = f"{split_hash}\nSHA256(APK)\n{package_name}\n{version_code}\n"
      jobs.append(_SplitJob(
          split=split,
          payload=payload,
          label=_split_label(package_name, split, index, len(splits))))

  output_filename = (
      PREINSTALLED_OUTPUT_FILENAME if preinstalled_only else OUTPUT_FILENAME
  )
  output_path = os.path.join(os.path.dirname(packages_file_path),
                             output_filename)

  if jobs:
    logger.info("Verifying %d APK split(s) in one batch verifier run...",
                len(jobs))
  try:
    _verify_splits(jobs, verifier_executable, logger, cache_dir,
                   progress=progress)
  except PinnedRootMismatchError as e:
    logger.error("Inclusion proof check aborted due to pinned checkpoint "
                 "root mismatch: %s", e)
    if os.path.exists(output_path):
      try:
        os.remove(output_path)
        logger.info("Removed stale inclusion proof results file at %s",
                    output_path)
      except OSError as remove_err:
        logger.warning("Failed to remove stale inclusion proof results file "
                       "at %s: %s", output_path, remove_err)
    if raise_on_pin_mismatch:
      raise
    return False

  filtered_packages = []
  for p in packages_list:
      if "name" in p and "versionCode" in p and "splits" in p:
          pkg_info = {
              "name": p["name"],
              "versionCode": p["versionCode"],
              "splits": p["splits"]
          }
          if "hash" in p:
              pkg_info["hash"] = p["hash"]
          if "isPreinstalled" in p:
              pkg_info["isPreinstalled"] = p["isPreinstalled"]
          if "isUpdatedSystemApp" in p:
              pkg_info["isUpdatedSystemApp"] = p["isUpdatedSystemApp"]
          if "isApex" in p:
              pkg_info["isApex"] = p["isApex"]
          filtered_packages.append(pkg_info)

  output_json = {
      "schemaVersion": SIGNAL_SCHEMA_VERSION,
      "source": os.path.basename(packages_file_path),
      "totalPackages": len(filtered_packages),
      "packages": filtered_packages,
  }

  try:
    with open(output_path, "w") as f_out:
      json.dump(output_json, f_out, indent=2)
    logger.info("Inclusion proof results written to %s", output_path)
  except Exception as e:
    logger.error("Failed to write results to %s: %s", output_path, e)
    return False

  unchecked_jobs = [
      job for job in jobs
      if job.split.get("inclusion_proof_verified") is None
  ]
  if unchecked_jobs:
    causes = _format_unchecked_causes([
        job.split.get("inclusion_proof_error", "") for job in unchecked_jobs
    ])
    logger.error(
        "Inclusion proof check incomplete: %d of %d APK split(s) could not be "
        "checked (%s). Unchecked splits were recorded as null in %s.",
        len(unchecked_jobs), len(jobs), causes, output_path)
    return False
  return True


def main():
  parser = argparse.ArgumentParser(
      description="Perform inclusion proof check on packages.txt. By default, "
                  "pre-fetches and caches transparency log entries locally "
                  "before verifying individual package splits. Exits 0 when "
                  "all splits are conclusively checked and results are written "
                  "to disk (even if individual splits are not in the log) and "
                  "exits 1 on input errors, execution errors, unchecked splits "
                  "(log data could not be read or verified, or verifier could "
                  "not run), or a pinned checkpoint root mismatch.",
      formatter_class=argparse.ArgumentDefaultsHelpFormatter)
  parser.add_argument("--packages_file", required=True,
                      help="Path to packages.txt file.")
  parser.add_argument("--verifier_path", required=True,
                      help="Path to verifier executable.")
  parser.add_argument("--cache_dir", required=False, default=None,
                      help="Custom root directory for local cache used by "
                           "verifier. If unspecified, defaults to system cache "
                           "directory.")
  parser.add_argument("--cache_prefetch_concurrency", required=False, type=int,
                      default=DEFAULT_PREFETCH_CONCURRENCY,
                      help="Number of concurrent workers for fetching Tessera "
                           "entry tiles when pre-fetching log entries.")
  parser.add_argument("--cache_prefetch_timeout", required=False, type=int,
                      default=DEFAULT_PREFETCH_TIMEOUT,
                      help="Timeout in seconds for pre-fetching transparency "
                           "log entries before falling back to on-demand "
                           "fetching.")
  parser.add_argument("--no_prefetch", required=False, action="store_true",
                      help="If specified, disables pre-fetching and caching of "
                           "transparency log entries before running inclusion "
                           "proof checks.")
  parser.add_argument("-D", "--debug", required=False, action="store_true",
                      help="If specified, debugging mode is turned on.")
  args = parser.parse_args()

  logger = logging.getLogger(__name__)
  if args.debug:
    logger.setLevel(logging.DEBUG)
  else:
    logger.setLevel(logging.INFO)
  s_handler = logging.StreamHandler()
  s_format = logging.Formatter(
      "%(levelname)s:%(filename)s:%(funcName)s(%(lineno)d): %(message)s")
  s_handler.setFormatter(s_format)
  logger.addHandler(s_handler)

  # Turn SIGTERM into an exception so that running verifiers are killed
  # instead of being left behind, then die by SIGTERM as before.
  terminated = False
  with termination.sigterm_raises():
    try:
      ok = perform_inclusion_proof_check(
          args.verifier_path,
          args.packages_file,
          logger,
          cache_dir=args.cache_dir,
          concurrency=args.cache_prefetch_concurrency,
          timeout=args.cache_prefetch_timeout,
          prefetch=not args.no_prefetch)
    except termination.Terminated:
      terminated = True
  if terminated:
    termination.die_by_sigterm(logger)
  if not ok:
    sys.exit(1)


if __name__ == "__main__":
  main()
